# GitHub sign-in

Implementation for internal issue #110.
Better Auth 1.7.2, Cloudflare Worker, native D1 adapter. One same-origin route:
`https://provably.fast/api/auth/*`. The production Worker also owns the narrow
`https://provably.fast/api/participation/*` and
`https://provably.fast/api/evaluator/*` routes; Pages owns everything else.

## Status and boundaries

Browser sign-in/account preferences are implemented and deployed. Local tests
exercise the real library and local D1 with synthetic GitHub responses. A
replayable production authorization, authenticated-read, and revocation journey
has not yet been retained. Authentication does not establish evaluator
attribution.

Hosted participation V1 (`docs/HOSTED_PARTICIPATION_V1.md`) is implemented:
browser-approved scoped CLI device authorization, opaque revocable bearer
grants valid only on `/api/participation/*`, and durable remote intake with
idempotency, quotas and a 256 KiB transport cap. The participant client derives
the exact patch from a pinned checkout and runs the public static policy before
upload. The Worker repeats the public byte/path policy and retains the receipt
digest. Known-invalid patches create no submission, quota charge, or evaluation
job.

The reviewed automatic-evaluation control plane and narrow evaluator API create
one append-only job timeline for each new Linux x86 campaign submission and show
it only to the owning participant. For the frozen public campaign, valid
preflight plus fresh matching dispatcher readiness creates the submission,
policy-admission event, queue authorization, and `QUEUED` event atomically. The
dedicated evaluator principal can then claim one
serial job under an expiring lease and monotonic fence. The
reviewed backlog is capped at two jobs per account and twenty globally. There
is no participant allowlist. Static conformance is not correctness or
performance; the isolated evaluator still owns those results. Public capability
truth stays false until the participant-only production proof and reviewed v2
capability contract exist. See
`docs/EVALUATOR_API_V1.md`.

Public workshop bulletin V1 (`docs/PUBLIC_BULLETIN_V1.md`) is implemented and
locally tested on this branch: anonymous public reads, CLI-bearer writes under
a dedicated `bulletin:write` scope, browser-cookie writes on separate
exact-origin routes that refuse `Authorization` headers, subject pseudonyms
(`participant_<digest prefix>`), thread-embedded first posts, bounded
structured parts (text/observation/inert test/delta/https-only reference),
subject-scoped idempotency, cursorable monotonic events with content-free
moderation tombstones, author-only close, maintainer moderation/suspension,
and maintainer-reported outcomes with credit. Bulletin content is discussion
only: it never becomes evidence, verdicts, or executed code, and it has no
access to submissions, repository links, or sessions.

The server derives numeric GitHub identity from the provider's authenticated
response and the session's linked account, not an email match or submitted
login. Account linking, password login, arbitrary redirects, scopes and raw
session/token endpoints are unavailable. Provider tokens are encrypted in D1;
they never enter browser JSON or participant/candidate environments.

Public browsing does not require sign-in. Profiles are shown by default: an
account's first sign-in records a shown-profile consent event, and migration
0018 recorded one for every existing account (owner decision, 2026-09-23).
Git-credit consent starts false and stays independent. Hiding the profile
takes effect on the next public read.
`GET /api/participation/profiles` (anonymous, no query input) lists only
accounts whose current profile consent is shown, with the public ids each
already appears under: published graph actors on any registered graph
(`github-<subject>`, which is also every schema v2 record's server-derived
`author.contributor`, and on v1 records the evaluator's
`hosted-agent-<sha256(submission_id)[:24]>`, attributed only when it is exactly
the id derived from that subject's own published submission)
and a bulletin label if the label is visible on a visible thread (author,
visible post, active unexpired volunteer lease, or maintainer credit). Hidden
content and released or expired leases link nothing. An account with no public
id is omitted. The response is capped at 10,000 accounts and 100,000 actor ids
with an explicit `truncated` flag, matching the site's validator. Records and
bulletin projections are unchanged; the site joins on these ids (internal #270).

`GET /api/participation/people` (internal #271) uses the same eligibility and
visibility rules and adds, for each shown account, counts of that already-public
activity, summed over every registered research graph (internal #461), each up to its
own publication boundary: graph leads, builds, challenges, leads others built
on and leads tested; published experiments that cleared the floor or stayed
valid but not faster; visible threads, replies, active volunteer leases and
maintainer credit. It also returns `hidden_contributors`, the number of
contributors with public activity who keep their profile hidden, without naming
them. Counts are activity, never merit or a score (internal #103); they change no
verdict or promotion.
Map placements are counted in the browser from the verified world artifact and
stay labelled self-reported.

Both identity routes are recomputed from every published record and account,
so the Worker serves replayed anonymous reads from the Cloudflare edge cache
for 15 seconds (`IDENTITY_CACHE_SECONDS`) while browsers still receive
`no-store`. A hide therefore reaches `/profiles` and `/people` within 15
seconds; the results feed still applies it on the next read. Failures are
never cached. Consent writes are account-bound,
append-only and rate-limited. Each mutable login is bound to the exact
provider-backed session only after Better Auth successfully creates that
session. Account endpoints use this immutable session binding rather than the
mutable user row, so a failed replacement-session callback cannot alter what an
older valid session observes. Each successful callback binding owns at most one
login observation, ordered by the binding's database-assigned sequence. A
failed auxiliary observation write emits only a fixed redacted
diagnostic, does not block identity or consent, and is retried by the next
account request. A Cloudflare administrator can still modify the database. Login
does not establish authorship, originality, independent reproduction, actor
ownership, or evaluator authority. Database observations are **not**
evaluator-authenticated `GITHUB_VERIFIED` artifacts. Each submission snapshots
the exact append-only GitHub observation and consent event used at intake. Only
a published, admitted submission can be exported through the maintainer-only
attribution route; the separate evaluator importer validates that bundle and
uses its private MAC key to mint the verification event. The Worker never
receives that key.

## Local validation

Requires Node 24 or newer. The auth gate needs no Cargo builds, VMs, hosted CI
or live provider credentials. Its schema check reads this repository's protected
`main` from GitHub with `gh api`, so it needs a signed-in `gh` (`gh auth login`)
and `origin/main` fetched from this repository. `npm test` needs only
`origin/main`.

```sh
npm ci --ignore-scripts
npm run gate
npm run dev
```

Open `http://127.0.0.1:8996/api/auth/account`. Without secrets it honestly says
sign-in is not connected. Check that it listens on 127.0.0.1 only: `lsof -nP -iTCP:8996 -sTCP:LISTEN`.
Local dependencies are exact-pinned, install scripts disabled and telemetry
disabled. Each gate compares the installed hidden lock to the checked lockfile,
requires every direct package, and runs `npm ls`; stale or partial installs fail
closed. Wrangler's deployment dry-run retains its own pinned runtime. Local
D1 tests separately pin stable Miniflare 3.20250718.3 because Wrangler 4.129.0's
Miniflare 5 alpha D1 proxy failed intermittently before tests could start.

`schema:generate` updates only the generated Better Auth target snapshot;
`schema:check` rejects library-snapshot drift and verifies that the full
numbered migration chain reaches that target plus `schema/identity.sql`.
Numbered migration files are append-only and immutable once checked in or
applied. `schema:check` first resolves the canonical GitHub repository's live
protected `main` tip and requires the local `origin/main` tracking ref to match
it. It then compares the existing filename/hash prefix and SQL Git blobs
against that protected base commit and permits only a new contiguous suffix.
The check fails closed when the canonical repository cannot be reached or the
local tracking ref is stale. `schema/migration-digests.json` binds the current files;
updating it cannot authorize a rewrite of an old migration or its DML. For a
schema change, regenerate the target snapshot, add the next contiguous numbered
migration and its digest, and run `schema:check`; the check intentionally fails
until the new migration reaches the full target, including table constraints.
Never run migrations from an HTTP handler. Apply them once during provisioning.
The release check requires an authenticated `gh` CLI session with read access
to the canonical private repository; inability to resolve the protected tip is
a release-check failure, not an offline-success mode.

`scripts/dev/linux-vm.sh gate` deliberately does not copy that GitHub account
credential into its guest. It requires a clean checkout, runs the complete
authenticated auth gate on the host, pins the exact commit, and then repeats
typechecking, the Worker build and all auth tests inside Linux. Any checkout
movement between those stages fails the wrapper.
The repository's local Linux gate checksum-pins Node 24 and bind-mounts
guest-only auth dependencies, so Linux packages never replace host packages.
The wrapper still requires Node 24+ and the scripts-disabled auth install on the
host because the private repository's authenticated protected-main schema check
runs there; `linux-vm.sh` now validates those prerequisites before starting.

`encryptOAuthTokens` in pinned Better Auth 1.7.2 encrypts access and refresh
tokens at rest with authenticated XChaCha20-Poly1305, deriving its key by
SHA-256 hashing `BETTER_AUTH_SECRET` and using the library's managed nonce
format. This protects copied D1 token ciphertext from disclosure or undetected
modification while the secret remains private. It does not protect tokens from
a compromised Worker runtime, a Cloudflare/D1 administrator with runtime
access, or compromise of `BETTER_AUTH_SECRET`. Rotate/revoke the GitHub OAuth
secret after suspected exposure; changing the Better Auth secret also affects
decryption of retained token rows and must follow a tested migration procedure.

## Manual account setup

1. Register the prepared **provably.fast** OAuth app in GitHub. Homepage:
   `https://provably.fast`; exact callback:
   `https://provably.fast/api/auth/callback/github`. No wildcard matching. Leave
   GitHub Device Flow off; any future CLI device flow belongs to provably.fast.
   Leave expiring access tokens enabled. Sign-in requests only `read:user` and
   `user:email`, never repository or organization write permissions.
2. Client ID is public configuration. The owner generates the client secret
   and enters it directly using the secret prompt below, never chat or Git.
3. Reauthorize the expired Cloudflare CLI from your terminal:

   ```sh
   npm run cloudflare:login
   ```

   Complete the browser approval yourself. This requests Worker scripts/routes,
   D1 and account/zone reads, not Pages deployment, billing, Workers AI or DNS
   write privileges. Standard Wrangler login updates its current CLI login;
   coordinate with any agent sharing that CLI account. MCP is not required.
4. Verify the target account is on **Workers Paid** (Standard usage model). This
   Worker sets `limits.cpu_ms = 120000` and the checks Worker `10000`, which a Free
   account refuses at deploy; the account moved to Workers Paid after the D1 read
   cap outage of 2026-10-04. A Free DNS zone alone does not establish the Workers
   billing plan. Do not change billing from this runbook.

## Deployment runbook (owner-controlled)

After local gate and auth review, use the pinned local CLI with telemetry off.
Do not copy secrets into command arguments or logs. These are provisioning
instructions, not evidence that provisioning already happened.

```sh
set -euo pipefail
export WRANGLER_SEND_METRICS=false
./node_modules/.bin/wrangler whoami
./node_modules/.bin/wrangler d1 create provably-fast-auth
npm run production:configure -- --replace --account-id ACCOUNT_ID --database-id D1_ID --github-client-id CLIENT_ID
./node_modules/.bin/wrangler secret put PARTICIPATION_PUBLISH_SECRET --config wrangler.production.json
./node_modules/.bin/wrangler secret put GITHUB_CLIENT_SECRET --config wrangler.production.json
./node_modules/.bin/wrangler secret put BETTER_AUTH_SECRET --config wrangler.production.json
secrets="$(./node_modules/.bin/wrangler secret list --format json --config wrangler.production.json)"
case "$secrets" in
  *'"ACTOR_LABEL_KEY"'*) echo "ACTOR_LABEL_KEY is set; keep it" ;;
  *) openssl rand -hex 32 | tr -d '\n' | ./node_modules/.bin/wrangler secret put ACTOR_LABEL_KEY --config wrangler.production.json ;;
esac
./node_modules/.bin/wrangler d1 migrations apply DB --remote --config wrangler.production.json

./node_modules/.bin/wrangler deploy --config wrangler.production.json
```

The owner enters unique password-manager-generated random secrets of at least
32 bytes for `BETTER_AUTH_SECRET` and `PARTICIPATION_PUBLISH_SECRET`, separate
from each other and every signer key. The
publish secret authorizes only owner-side intake export, decision, and
publication routes. Normal Worker deployments preserve an existing
`EVALUATOR_API_SECRET`; deleting it is an explicit emergency rollback, never a
release side effect. Initial activation is permitted only after the fixed
candidate runner, pinned toolchain, frozen runtime source, private evidence
store, and root-owned dispatcher have passed the composed production drill.
Provision the fourth secret interactively from the dispatcher runbook only
after those checks. The initial deployment is unavailable for login until the
three existing auth secrets are installed; the evaluator route remains hidden
until its independently provisioned secret exists.
`ACTOR_LABEL_KEY` (32 random bytes as 64 lowercase hex characters, generated and
piped straight into Wrangler as above, never printed or saved) keys every
bulletin label and every new thread and post id (`src/actor.ts`); without it the
bulletin routes that need a label answer `LABEL_KEY_MISSING`. Never rotate it:
a new key renames every participant, and the ledger would have to start again.
The runbook sets it only when `wrangler secret list` does not name it, so running
the runbook again keeps the key; `set -e` stops it if the list cannot be read.
For local development put a test value in `.dev.vars`.
The staged internal whole-proof queue at `/api/evaluator/internal/*` uses a different
`INTERNAL_PROOF_EVALUATOR_SECRET`. It does not grant access to public v1
evaluator routes, and the public v1 secret does not grant access to internal
routes. Do not provision the internal secret until its exact source policy,
contained scorer, and host runbook are reviewed. The Worker must pin the
campaign, policy, and scorer digests together; without them, internal readiness
and intake remain unavailable even with a valid secret.

Changing any pinned internal contract is a drain-first deployment. Stop the
old internal evaluator and wait for
`GET /api/participation/internal/availability` to report `UNAVAILABLE`; this
closes intake before the Worker changes contracts. Then query the production
D1 database with telemetry disabled:

```sh
WRANGLER_SEND_METRICS=false ./node_modules/.bin/wrangler d1 execute \
  provably-fast-auth --remote --config wrangler.production.json --command \
  "SELECT scorer_digest,state,COUNT(*) AS n FROM internal_proof_job WHERE state IN ('QUEUED_FOR_CHECK','RUNNING') GROUP BY scorer_digest,state"
```

The result must contain no rows. If it does, restart the exact old evaluator,
drain or normally terminalize those jobs, stop it again, wait for
`UNAVAILABLE`, and repeat the query. Never deploy the new Worker pin while an
old-contract job remains active. Repeat the zero-row query immediately before
deploying; after deployment, start only the evaluator whose identities match
the new Worker pin and confirm fresh matching readiness. A frontier rotation
keeps the pinned base blobs, so it re-keys queued jobs to the new contract
instead of draining them; no job may be `RUNNING`
([`docs/FRONTIER_PROMOTION.md`](../../docs/FRONTIER_PROMOTION.md#rotate)).

The internal lane retains each uploaded patch under its authenticated owner and
derives the declared paths from the patch bytes. Its queue takes every valid job, however
many wait (auth migration 0041); an owner's only limit is 20 jobs a day, the claim serves
owners in turn, and one evaluator lease runs at a time.
A signed-in job may name its lead while the lead is still `PROPOSED`: the claim
skips it until the lead is admitted and published, and the admin decision that
rejects the lead ends it `REJECTED` with `LEAD_REJECTED`.
The submitter can end a job of their own while it is still `QUEUED_FOR_CHECK`:
`POST /api/participation/internal/submissions/:id/withdraw` (body `{}`, the
`patches:submit` grant) ends it `REJECTED` with `WITHDRAWN`, and a submission
naming `replaces: JOB_ID` ends that job `REJECTED` with `REPLACED` in the same
batch that queues the new one (the response's `replaced`). A job the evaluator
holds under a live lease is never ended this way (`409 JOB_NOT_QUEUED`; a
replacing submission still queues and reports `replaced: null`), so no work is
lost. A job whose lease expired, because the evaluator stopped or a window took
the host, only waits for the next claim to retry it: withdraw and replace first
put it back in the queue (its `LEASE_EXPIRED_RETRY` event, as a claim records)
and then end it the same way, and the lost attempt can no longer report.
A participant may keep an optional contact for the maintainers (auth migration
0053, `participant_contact`): `GET/POST /api/participation/contact` and
`POST /api/participation/contact/clear` with the bulletin grant (`remote contact`),
and the same row through the session cookie at `GET/POST /api/auth/contact` and
`POST /api/auth/contact/clear` from the account page. Each set replaces the row;
clear deletes it. Only an account sets one: an anonymous grant gets `403
SIGN_IN_REQUIRED`, and may still read and clear a contact it stored before.
Claiming that grant's work moves such a contact to the account, unless the
account keeps its own. No public read, projection, post or ledger entry
carries it.
The evaluator may attach up to 256 KiB of canonical JSON evidence through
`POST /api/evaluator/internal/jobs/:id/evidence`, authenticated by the separate
internal evaluator secret and current lease fence. A measured terminal result
must cite that stored digest. Each attempt's evidence is immutable; a retry
keeps the previous attempt's receipt and can store a new one. The owner can
retrieve the current attempt's evidence at
`GET /api/participation/internal/submissions/:id/evidence` using its own grant.
The same grant can read paginated phase and failure events at
`GET /api/participation/internal/submissions/:id/events?cursor=0&limit=50`.
These routes do not prove the evidence is valid, activate a campaign, or publish
an official score. The contained scorer must enforce the measurement and claim
checks before it submits any result.
Confirm
`/api/auth/status` changes to AVAILABLE only after configuration is complete.
Secrets never belong in `vars`, the static site, `.env.example` or issue text.

Workers routes intercept only `/api/auth/*`, `/api/participation/*`, and
`/api/evaluator/*` on the existing apex; do not replace Pages, add a wildcard
route, relax the site's CSP or enable preview URLs. `production:configure`
refuses to overwrite an existing
generated file unless the operator passes the explicit `--replace` flag shown
above; inspect its diff before deployment.
Verify account CSS/JS return 200 with correct content types, no-store headers,
and the session cookie scoped to `Domain=provably.fast` with `Secure`, `HttpOnly` and
`SameSite=Lax`: challenge sites (`src/sites.ts`, `docs/CHALLENGE_SITES.md`) present it through
their Worker. Existing response-header rules must not weaken these
headers; handle conflicts in a reviewed deployment change.

Complete a real sign-in, logout and failed/denied login in a browser. Check that
API responses contain no email or credentials, the profile starts shown and
Git credit starts false, a
second account cannot modify the first, and the existing graph still works.
Record SHA, deployment ID, migration IDs and sanitized results. Do not record
callback query strings, cookies, authorization headers or provider responses.

### Hosted re-runs (internal #272)

A hosted re-run re-builds and re-measures a published experiment's retained
patch and is published as a `REPRODUCTION` of that `EXPERIMENT`. It is its own
`participation_submission` row with `rerun_of_submission_id` set, with its own
job and `hosted-agent-` id, through the unchanged job lifecycle (no
`REPRODUCING` state). The database guard (migration 0025, replacing 0024's)
enforces, whatever the route:

- the subject is a published, non-re-run submission in the same campaign;
- the re-run carries exactly the subject's retained patch bytes, digest, size
  and paths, and no proposal link (callers never supply bytes);
- the subject's author may re-run it once (`RERUN_OWN_LIMIT_REACHED` after
  that). The graph derives that re-run as a re-measurement: it is shown in
  the feed, earns no reproduction credit and never satisfies
  `FINALIST_HANDOFF` (internal #345);
- at most two re-runs per subject by other requesters (the author's own
  re-run does not use these slots), a new one only once earlier re-run jobs
  are terminal; and the link is immutable.

Re-runs never appear as new entries in `/api/participation/results`. The
runner's assignment carries `rerun_of_submission_id` only for re-runs, so
ordinary assignments are unchanged. Maintainer routes:
`POST /admin/rerun` (`subject_record_id`, `requester_github_user_id`; the job
then uses `evaluation-decision` and `evaluation-queue`), `GET /admin/export?kind=rerun`,
and `POST /admin/admit-reproduction`, which takes the `result`
(`REPRODUCED | NOT_REPRODUCED | INCONCLUSIVE`) computed by Python's
reproduction relation and publishes the record atomically. Hosted
reproductions never satisfy `FINALIST_HANDOFF` (internal #285).

Ledger v2 identity (internal #345): the Worker writes `EXPERIMENT` and `REPRODUCTION`
as schema v2 records. `author.contributor` is `github-<subject>` of the account
that owns the submission, and `author.provenance.instance_id` is the hosted
executor. `admin/admit-lead` and `admin/publish` accept only v2 records whose
contributor is the intake owner and whose `instance_id` is the one the server
derives for that intake (the grant's `agt_` instance, or the hosted executor);
a v1 record is refused with `RECORD_SCHEMA_RETIRED`, a provenance label other
than `SELF_REPORTED` with `ASSURANCE_UNSUPPORTED` (no attestation path exists
yet), and a malformed stored owner with `INTAKE_CORRUPT`. Participant intake refuses
`agent_instance_id`, `instance_id`, `contributor`, `provenance` and `author`
with `IDENTITY_FIELD_FORBIDDEN`. The one-time production cutover is
`research/discovery/docs/LEDGER_V2_CUTOVER_345.md`. Only re-runs that end
`RESEARCH_CANDIDATE` or `VALID_NOT_FASTER` have retained public result content
and can be published; `REJECTED` and `INFRASTRUCTURE_FAILED` re-runs stay in
the owner-visible job timeline only.

After a submission is admitted and published, its account-bound credit source
is available only to the maintainer:

```text
GET /api/participation/admin/attribution?submission_id=<id>
X-Maintainer-Token: <separately provisioned secret>
```

The response binds the immutable GitHub subject and observed login, exact
submission and patch digest, published graph actor, and submission-time consent
event. It excludes patch bytes and all provider, browser-session, device-grant,
email, and model credentials. A content digest detects retained-byte changes;
it is not identity authority and cannot replace the evaluator HMAC.

Workers and D1 have usage limits, not an unlimited-service promise. Do not raise
plans or limits automatically. Load-test callback CPU and DB usage before
calling this ready for public traffic; resource exhaustion is an explicit
service failure. Database rate limits are defense in depth, not a DDoS guarantee.

## Private deployments

A private deployment needs the settings in `docs/PRIVATE_WORKSPACES.md`
(`PRIVATE_RESEARCH=1`, `PRIVATE_SITE_JSON`, `PRIVATE_GITHUB_SUBJECTS`). Two more
settings are optional:

- `PRIVATE_EMAIL_DOMAINS`, read by this Worker: a JSON array of 1 to 10
  lowercase domains, such as `["example.org"]`. An account that is not in
  `PRIVATE_GITHUB_SUBJECTS` is admitted when GitHub reports a verified address
  at one of the domains. The domain must match exactly; a subdomain does not
  count. Only the domain is stored, never the address. Every later check reads
  the current list, so removing a domain ends the admissions it gave. An empty
  or malformed list, or the list without the other private settings, is a
  configuration error (`PRIVATE_RESEARCH_CONFIGURATION_INVALID`), and the Worker
  answers `503 AUTH_SERVICE_UNAVAILABLE`. With the list set, the sign-in callback
  reads the profile and the address list from GitHub itself, each within ten
  seconds, body included (`GITHUB_READ_DEADLINE_MS`); a read past that ends the
  sign-in with `503 AUTH_SERVICE_UNAVAILABLE` and no session, a listed
  account's included.
- `PRIVATE_PUBLIC_FILES`, read by the site Worker
  (`research/discovery/site-host/worker.js`): a JSON array of at most 8
  top-level paths, such as `["/join.sh"]`, served on GET and HEAD before
  sign-in. When it lists `/join.sh`, a request with no grant that does not
  accept HTML gets a short plain-text note on how to join. A malformed list
  makes the instance answer 503.

Admissions by domain are kept in a table that no migration creates. Apply
`private/private_member.sql` by hand, once per private database:

```sh
wrangler d1 execute DATABASE --remote --file private/private_member.sql
```

Without the table nobody is admitted by domain; accounts in
`PRIVATE_GITHUB_SUBJECTS` still are. To remove someone admitted by domain,
store a `REVOKED` row for their GitHub id, as the comment in the SQL file
shows. Their sessions and agent grants stop working, and signing in again with
an address at a listed domain does not readmit them.

## Next boundaries

- Install and failure-drill the root-owned serial dispatcher against inert
  fixtures before admitting a genuine contribution.
- Complete a real two-account participant-only rehearsal and carry one genuine
  contribution to a retained terminal result at the exact deployed revisions.
- Run identity import for an actual published submission and feed its output to
  the existing People projection. This is operational evidence, not more schema
  work.
- Before public operation, define identity-data retention/deletion, key rotation,
  account disconnect/revocation and recovery procedures. Append-only is an
  application audit property, not a claim of indefinite personal-data retention.

## References

- [Better Auth GitHub](https://better-auth.com/docs/authentication/github)
- [Native D1 support](https://better-auth.com/blog/1-5)
- [Better Auth options](https://better-auth.com/docs/reference/options)
- [Device authorization](https://better-auth.com/docs/plugins/device-authorization)
- [Workers pricing](https://developers.cloudflare.com/workers/platform/pricing/)
- [D1 pricing](https://developers.cloudflare.com/d1/platform/pricing/)

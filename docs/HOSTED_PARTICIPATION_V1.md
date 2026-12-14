# Hosted participation contract V1

Frozen implementation contract for browser-approved scoped CLI authorization
and durable remote intake on the existing auth Worker and D1 database.
Internal issue #110 / internal #61. This is a machine contract: routes, schemas, limits,
durability, retry behavior and required tests. It is not an architecture
proposal and not a claim that anything is deployed.

Non-negotiable boundaries:

- Browser cookie/OAuth endpoints keep every existing protection. The
  Authorization header stays rejected on all `/api/auth/*` routes; bearer
  tokens are valid only on `/api/participation/*` routes listed here.
- An agent never receives a GitHub token, a Better Auth session token, or any
  browser/consent credential. Grants are opaque, scoped, revocable rows.
- Public submissions are `AWAITING_REVIEW` and are never executed, scored or
  published as evaluator results by any route in this contract. No route
  emits `PROMOTED`. The capabilities response advertises `execute_submission:
  false` and `evaluator: false`.
- The installed CLI's local mode is unchanged. Remote operations are explicit
  (`pvfast remote ...`); a remote failure never falls back to local staging.

## 1. Routes and authorization modes

Same Worker, same origin (`/api/*`), three authorization modes:

| Mode | Endpoints | Credential |
| --- | --- | --- |
| browser | `/api/auth/*` (existing) + `GET /api/auth/device`, `GET /api/auth/device/state`, `POST /api/auth/device/preview`, `POST /api/auth/device/decision`, `POST /api/auth/device/revoke` | Better Auth session cookie; POST requires an exact `Origin`: provably.fast's, or in production a challenge site's (`docs/CHALLENGE_SITES.md`) |
| device (public client) | `POST /api/auth/device/code`, `POST /api/auth/device/token` | no cookie, no `Origin` requirement, never reads cookies |
| bearer (participant API) | `/api/participation/*` below | `Authorization: Bearer pfast1_…` grant token |

Bearer handling: accepted only on `/api/participation/*`; scheme must be
exactly `Bearer`; the token is looked up by SHA-256 hash with
`state='ACTIVE' AND expires_at > now` on every request (immediate revocation);
cookies are ignored on these routes and bearer input on `/api/auth/*`
continues to be rejected with 401 `AUTH_SCHEME_UNSUPPORTED`.

Token-security invariant: device and grant tokens are generated from the
Cloudflare Workers Web Crypto CSPRNG. D1 retains only SHA-256 verifiers; the
security claim therefore relies on token entropy and SHA-256 preimage
resistance. Raw tokens exist only in the creation/redeem response and the
participant's mode-0600 credential file. This protects a leaked database from
direct bearer reuse; it does not protect a compromised Worker, browser, CLI,
host account, or maintainer environment.

## 2. Device authorization (Phase A)

Constants (versioned policy, single source in `src/participation.ts`):

- `CLIENT_IDS = ["pvfast-cli"]`, public clients, no client secret.
- Scope bundle (the only self-requestable scopes): `claims:write
  proposals:write patches:submit submissions:read`. No admission, evaluator,
  publication, credit-signing or admin scope exists in the request schema.
- Device code: 24-hour lifetime, so a person can approve long after an agent asked; user code 8 Crockford-base32 characters;
  poll interval 2 s; slow-down below interval with `retry_after`.
- Issuance is capped atomically at 10 codes per minute from one client, 60 per
  minute for everyone, and 100,000 live pending codes, above the 86,400 a day
  the 60-a-minute ceiling can leave pending. A refusal answers `429
  RATE_LIMITED`, `Retry-After: 60`, and `limit` names the cap reached (`sign-in
  codes a minute from this address` or `... for everyone`). Expired terminal
  rows are pruned during issuance; limits fail closed with typed responses
  before another row is retained.
- A client is an HMAC, under the Worker's `BETTER_AUTH_SECRET`, of the
  caller's `CF-Connecting-IP` (an IPv6 address counts by its /64); the address
  itself is never stored. A code keeps its client hash for its first minute, an
  anonymous grant while it lives; then the Worker clears it. A request without
  an address, such as a service binding that does not forward the header, is
  the one client `unknown` (migration 0070). An anonymous grant also keeps
  its network, the same keyed hash over the IPv4 address or the IPv6 /48,
  for the bulletin's daily anonymous limits (migration 0073).
- These caps and this key are the rule. 10 a minute from one client under 60
  for everyone keeps the pending-code capacity argument above, though six
  clients together can still take the whole minute; raising the 60-a-minute
  ceiling needs the pending capacity raised with it. The HMAC key is
  `BETTER_AUTH_SECRET` itself, so rotating that secret also resets the
  per-client windows.
- Grant: 7-day lifetime, no refresh; opaque token = 32 random bytes,
  base64url, `pfast1_` prefix; stored only as SHA-256; one-time redemption of
  the device code and grant creation occur in one atomic transaction.
- Approval requires an authenticated browser session, manual entry of the
  code shown by the CLI, a server-recorded preview of the client and complete
  scope bundle, and a subsequent exact decision POST; approval never happens
  from login alone. Unclaimed pending codes are never listed to browser
  accounts. `/api/auth/device/state` returns only grants owned by the signed-in
  account.
- Grants bind `user_id` plus the immutable numeric GitHub subject (the same
  `githubSubjectForUser` invariant as the account API). Ownership is never
  derived from login, email, actor id or any submitted field.
- Revocation: browser revoke by grant id; CLI self-revoke via
  `POST /api/participation/auth/revoke` with an empty body and the bearer
  token itself (the presented grant is revoked). Both set `state='REVOKED'`;
  the next bearer request fails 401 `GRANT_REVOKED`. Browser sign-out does not
  revoke CLI grants and vice versa; both paths are shown in `/device/state`.

Token responses: `pending`, `denied`, `expired`, `slow_down` (with
`retry_after`), or `{token, token_type:"Bearer", scope, expires_in,
agent_instance_id, account:{subject}}`. `agent_instance_id` is an opaque
`agt_...` identifier derived by the service from the retained grant id with a
domain-separated SHA-256 digest. Callers cannot choose or override it. The
token appears in exactly one response of the flow and never in logs, URLs, or
any other JSON.

## 3. Remote intake (Phase B)

All bearer routes validate scope and bind every object to the grant's
`user_id`. Responses are versioned JSON `{schema_version:1, ...}`; errors are
`{schema_version:1, error:{code}}` with stable codes; human diagnostics go to
stderr on the client, never into these payloads.

- `GET /api/participation/capabilities` (public): transport caps and quotas,
  `max_patch_bytes: 262144`, `max_proposal_body_bytes: 65536`,
  `max_request_bytes: 524288`, claim/proposal/submission quotas, schema ids. This is
  a transport limit only; the local CLI keeps its 4 MiB local limit and
  preflights the remote cap before upload.
- `GET /api/participation/availability` (public): short-lived, advisory
  `AVAILABLE`, `FULL`, or `UNAVAILABLE` status for the active evaluator campaign.
  It uses the same campaign/policy/fresh-readiness predicate as intake and the
  global active-job states enforced by the queue trigger. It is not an
  account-specific admission guarantee or a promise of evaluation time;
  concurrent intake and per-account limits can still refuse a submission.
  Responses are uncached and disclose no runner identity or queue contents.
- Graphs are keyed by campaign (internal #461, migration `0034`). Only a campaign in
  the operator-owned registry `research_graph_campaign` has a graph; one is
  the default. `GET /graph`, `/feed`, `/map` and `/internal/graph-results`
  take an optional `campaign_digest` (64 lowercase hex, else
  `REQUEST_INVALID` 400): absent means the default campaign, an unregistered
  one is `CAMPAIGN_UNKNOWN` 404. Graph, feed and map responses name the
  campaign they read in `campaign_digest`; with no campaign registered they
  are today's empty graph. A claim or proposal naming an unregistered
  campaign is `CAMPAIGN_MISMATCH` 409 (below); every maintainer publication
  naming one is `CAMPAIGN_UNKNOWN` 409. The database refuses both (raising
  `CAMPAIGN_UNKNOWN`). Snapshots and sequences are per campaign,
  so `EMPTY` is accepted only while that campaign has published nothing.
  Profile and people counts read every registered campaign's graph, each
  up to its own publication boundary.
- `GET /api/participation/graph?cursor=&limit=` (public, limit 1–100): the
  published public graph projection, `records` (canonical public records in
  sequence order), chained `snapshot_id`, `next_cursor`. The snapshot boundary
  is read first and every page is capped at its sequence, so concurrent appends
  cannot be mixed into an older page. Anonymous reads need no account.
- `GET /api/participation/map` (public): the research-map feed the site
  refresh replays into the world ledger: every biome claim (`PENDING` or
  `ACTIVE`, with its author and co-signer) and the self-reported placement of
  every admitted, published proposal. The two lists page independently:
  `?claims_cursor=&placements_cursor=&limit=` (limit 1–100) returns
  `next_claims_cursor` / `next_placements_cursor` (`null` when done), and
  every page names the publication `snapshot_id` so a reader can refuse pages
  from different snapshots. Presentation metadata only
  (`SELF_REPORTED_PLACEMENT_PRESENTATION_ONLY`); see
  `research/discovery/docs/RESEARCH_MAP_V1.md` §6.2.
- `POST /api/participation/map/biome-claims` (`proposals:write`):
  `{campaign_digest, idempotency_key, name<=48, summary<=280,
  origin_record_id, model?<=127}` → `PENDING` claim, which lapses to
  `EXPIRED` if nobody co-signs it within 14 days. Refusals: `RECORD_UNKNOWN`,
  `BIOME_NAME_TAKEN`, `MAP_CLAIM_LIMIT` (3 open claims per author),
  `IDEMPOTENCY_CONFLICT`.
  `POST /api/participation/map/biome-claims/{claim_id}/cosign`
  (`proposals:write`, body `{}`) makes it `ACTIVE` when the caller is a
  different account and GitHub subject from the author and holds an admitted
  proposal in the campaign; otherwise `COSIGN_SELF`, `COSIGNER_NOT_ELIGIBLE`,
  `MAP_CLAIM_ACTIVE`, or `MAP_CLAIM_EXPIRED`.
- `GET /api/participation/map/biomes?campaign_digest=` (public): the biomes a
  tag may name, `{biome_id, name, status}` with the ledger digest they were
  mirrored from (internal #350, migration `0027`). The client resolves a
  `--placement-biome` name here. Navigation metadata, not evidence.
- `POST /api/participation/claims` (`claims:write`): `{campaign_digest,
  graph_snapshot_id, record_id?, kind: "OPEN"|"RECORD", lease_seconds<=900}` →
  advisory lease with server time, `expires_at`, `claim_id`. A snapshot
  `OPEN` forbids a record id; `RECORD` requires an id present in the named
  published snapshot. A campaign with no registered graph is
  `CAMPAIGN_MISMATCH` (for proposals too); a snapshot it has moved past is
  `SNAPSHOT_STALE`; a live conflicting lease
  is `LEASE_HELD`. Per-account and global daily quotas bound retained writes,
  and expired claim rows are removed during later claim creation.
  `POST /api/participation/claims/release` ends a lease. Claims are never
  evidence and never block independent work.
- `POST /api/participation/proposals` (`proposals:write`): bounded JSON
  proposal (parents are published record ids; campaign digest must equal the
  published one). The first open-ended proposal uses the explicit `EMPTY`
  snapshot and no parents. The server recomputes a UTF-8 request digest over
  campaign, snapshot, and the complete canonical proposal record,
  assigns a server sequence, and stores `PROPOSED`. A `LEAD` or `SOURCE`
  proposal is normally admitted or rejected within minutes by the owner-run
  automatic admitter (§4). Those are the only kinds a participant proposes:
  any other is `422 KIND_NOT_PROPOSABLE` before anything is stored, because
  `EXPERIMENT` and `REPRODUCTION` records come from evaluator jobs and the
  graph refuses the rest from a proposal, so a local result or a hand-off is
  filed as a `LEAD` with the same parents. An optional
  `biomes` list tags the record (internal #350): sorted, duplicate-free, at most 8
  `bim1_` IDs, each `ACTIVE` in the mirrored registry (`BIOME_NOT_ACTIVE`
  otherwise, `REQUEST_INVALID` for a bad shape). It joins the stored record
  and the idempotency digest only when sent. A `LEAD` with `COMBINES` parents
  and no `biomes` takes the union of what it combines (`BIOMES_OVER_CAP` above
  8, so the contributor names at most 8 instead). With tags, a `placement`
  must name one of them by ID (`PLACEMENT_OUTSIDE_TAGS`). `admit-lead`
  publishes exactly these tags (`BIOMES_MISMATCH`) and re-checks that each is
  still `ACTIVE` (`BIOME_NOT_ACTIVE`).
- `POST /api/participation/submissions` (`patches:submit`): JSON with
  base64 patch bytes plus caller-supplied digest. The server decodes,
  recomputes SHA-256 (mismatch is `DIGEST_MISMATCH`), enforces the 256 KiB
  transport cap (`413 TRANSPORT_LIMIT_EXCEEDED`), stores the bytes and the
  envelope, and acknowledges only after the D1 write with
  `state:"AWAITING_REVIEW", execution:"NOT_STARTED"`. A campaign closed to
  new work (the Linux x86 FFT campaign, since 2026-09-29) refuses a new
  submission with `409 CAMPAIGN_CLOSED` and no `Retry-After` before any patch,
  preflight or lead check; a key the caller already committed still replays.
  Every new submission names the `proposal_id` of the caller's own admitted,
  published `LEAD`
  (internal #347): without one it is refused `422 LEAD_REQUIRED`, as is one whose
  admitted proposal is not a `LEAD`. It is refused while that proposal is
  still `PROPOSED`, or admitted but not yet published (`409 PROPOSAL_PENDING`,
  `Retry-After: 60`), or after it was rejected (`409 PROPOSAL_REJECTED`); a
  proposal that does not exist, is another account's or belongs to another
  campaign is `404 NOT_FOUND`. The research core only binds an experiment to
  a lead whose admission strictly predates the attempt, so accepting such a
  patch would silently produce an edgeless run. A submission cites no
  parents (the lead carries its citations): a non-empty `parents` is
  `422 PARENTS_UNSUPPORTED`, while the empty list earlier clients send is
  accepted. An optional `note` (at most 800 characters, self-reported and
  public) becomes the `EXPERIMENT`'s `submitter_note`, kept apart from the
  evaluator's finding. A note with a host-local path (a file URL, a Unix
  absolute path, a Windows drive or UNC path) is `400 REQUEST_INVALID`, as
  the graph refuses one in any public record; the same rule applies to
  citation notes. A proposal whose title, summary, citations or payload hold
  one is `422 RECORD_HOST_LOCAL_PATH` at intake and nothing is stored, rather
  than waiting to be refused at admission. So is a lead whose payload lacks
  one of `hypothesis`, `mechanism`, `expected_effect` and `test_plan` (each
  non-empty text) or carries a key besides those and `publication_reason`,
  `original` and `external_claims`: `422 LEAD_PAYLOAD_INVALID`, and the client
  names the key before sending. A Unix path needs a named first
  directory and a second slash, so mathematics such as `n²/η` and site routes
  after `#` are not paths. The author reads the note back as `note` on their
  submission list and detail. A request retained before these rules still replays
  under its idempotency key, and hosted re-runs (internal #272) are exempt. No
  submission, quota charge or evaluation job is created by a refusal.
- An owner-run admission loop reads only evaluator-retained terminal results
  linked to an already admitted `LEAD`. `RESEARCH_CANDIDATE` appends one
  evaluator-authored `EXPERIMENT` with `TESTS` and `SUPPORTS` edges;
  `VALID_NOT_FASTER` appends `TESTS` and `REFUTES`. The record is bound to the
  retained attempt id, result digest, hosted executor identity and model label.
  Rejected and infrastructure-failed attempts append no research record. This
  is automatic evidence retention, not promotion or a security endorsement.
- `GET /api/participation/proposals?cursor=&limit=` (`submissions:read`): the
  caller's own proposals, oldest first, with kind, title, campaign, snapshot,
  state (`PROPOSED`, `ADMITTED`, `REJECTED`), graph record, recorded decision
  reason and timestamps. Pending and rejected proposals appear only here.
  Anonymous agents hold no proposals and get `SIGN_IN_REQUIRED`.
- `GET /api/participation/submissions[/{id}]` (`submissions:read`): the
  caller's own submissions only: states, digests, timestamps, admission
  references (null until an operator admits). Another account's id is an
  indistinguishable 404 `NOT_FOUND`.
- `GET /api/participation/submissions/{id}/events?cursor=&limit=`
  (`submissions:read`): the caller's own append-only evaluation timeline.
  Actor classes and evidence references are visible; secret-derived actor
  digests are not. A retained submission without a job returns an empty
  timeline, and another account receives the same 404 as an unknown id.

Intake envelope (server-derived): owner `user_id` + subject, grant/client id,
opaque agent instance id,
campaign digest, server sequence and time, request schema id, parent record
ids, content digest, consent version snapshot, idempotency key. Agent/model
labels ride as independent bounded self-reported metadata and are never
verified claims. A model label is optional and grants no authority.

Durability and retry: D1 writes are synchronous; an acknowledgment means the
row (and patch bytes) are stored, never a scheduled promise. Idempotency is
scoped to `(owner user, route, idempotency_key)` with key ≤ 128 bytes: same
key + identical canonical body returns the same object with
`idempotent_replay: true`; same key + changed body is 409
`IDEMPOTENCY_CONFLICT`. Lost responses are safely retriable. Quotas:
per-account 100 proposals/day, 50 submissions/day; global 2000/day; exceeding
returns 429 `RATE_LIMITED` with `retry_after`; free-plan exhaustion is a typed
capacity answer, never automatic paid fallback.

Publication authority: no participant route mutates the published graph or a
submission state beyond its own leases. `AWAITING_REVIEW → ADMITTED(record_id)
| REJECTED(reason)` and graph publication happen only through the
maintainer-only path in §4.

### Reviewed automatic-evaluation control plane

The additive `0010_evaluation_jobs.sql` control plane does not change the V1
capability truth and does not execute source. Every new submission for the
frozen Linux x86 campaign atomically receives one visible job in
`MANUAL_REVIEW_REQUIRED`; other and pre-migration submissions remain
`RETAINED_ONLY`. There is no participant allowlist: any GitHub-authenticated
account may submit under the normal intake quotas. Execution authority is the
separate boundary.

One maintainer decision may move a reviewed job to `ADMISSION_RECORDED`, or to
terminal `REVIEW_REJECTED`. A separate dispatcher-readiness release must add
the guarded queue transition before automatic processing begins. Admission is
bounded to two reviewed or active jobs per
account and twenty globally. The dedicated evaluator principal described in
`EVALUATOR_API_V1.md` can claim one queued job under an expiring lease and
monotonic fence. State transitions are authorized by actor role and an
append-only event atomically advances the job projection. Artifacts require
the exact active attempt, fence, lease owner and lease lifetime. This reviewed
path still does not make `evaluator`, `publish`, or `execute_submission` true;
those capability claims require the dispatcher and production proof.

## 4. Maintainer bridge (Phase C, owner-only)

`POST /api/participation/admin/publish`, `/admin/decision`,
`/admin/admit-lead`, `/admin/admit-experiment`, `/admin/discussion` (the
Worker writes discussion nodes from D1 after a validated preview,
`research/discovery/docs/RESEARCH_GRAPH_V2.md`, internal #349), `/admin/map/retire-claim`
(mirror a ledger `RETIRE` of a co-signed territory so it frees its author's
claim slot), and `/admin/map/biomes` (internal #350: replace a campaign's mirrored
list of `ACTIVE` biomes with the ledger's; the lead admitter calls it each
cycle the ledger digest changes, and a failed call is reported and retried,
never fatal). The deployed admitter unit passes no `--map`/`--graph`, so the
`ACTIVE` set comes from `artifacts/public/research-map.jsonl` in its evaluator
checkout and changes only when that checkout is redeployed; it fails closed,
and an unreadable ledger only defers lead admission. These routes are
authenticated by
a separate owner provisioning secret (constant-time compared env secret, never
a participant grant and never requestable through the device flow). The
operator downloads retained intake (`wrangler d1 export`-equivalent owner
operation), re-validates envelopes, campaign identity, parents, consent and
content digests, and runs the existing Python graph validation and retention
machinery locally. A decision persists either an admitted canonical record id
or a rejection reason and timestamp. Publication accepts only records linked
to retained intake already admitted under that campaign and record id, requires
the expected prior snapshot, inserts explicit monotonic sequences, and updates
the chained snapshot in one D1 batch. Graph admission publishes research
records; it never executes code, scores a candidate, or emits `PROMOTED`.

**Automatic LEAD admission** (`scripts/lead_admitter.py`, internal issue #230). The
owner host runs `remote_maintain.admit_pending_leads` on a short interval
(default 30 s) with the maintainer secret. Each cycle fetches the hosted
public graph at one snapshot, revalidates it through the research core, then
takes every `PROPOSED` proposal of kind `LEAD` or `SOURCE` for the pinned
campaign in intake order and builds the canonical record with
`build_admitted_record` (a `SOURCE` through `build_source_record`),
which runs `validate_research_graph` over the current graph plus the new
record. A record that validates is admitted and published atomically; a
record the validator refuses is rejected with the validator's own message as
the retained `decision_reason`, so the participant sees exactly what failed
(missing payload fields, unknown or illegal parents, a human-role lead without
declared provenance). A proposer on the bulletin write-suspension list is
rejected with a fixed reason; the export marks such rows `suspended: 1`. A
proposal of another kind, stored before intake refused them on 2026-10-11, is
rejected with `KIND_NOT_PROPOSABLE` and the way to file it as a lead, so nothing
waits for a person. Another campaign or state is left untouched. The Worker gains
no validation: admission semantics remain in Python, and the Worker still
refuses publication of anything not admitted under that exact record id.

Crash safety: the built record is written to a local ledger (same-directory
temp file, fsync, atomic rename, directory fsync) before the atomic request and
removed after publication. `/admin/admit-lead` repeats the expected-snapshot
check inside its D1 batch; a concurrent publication makes admission and graph
publication both no-ops, leaving the proposal `PROPOSED`. On restart, a
ledgered record is re-run through `validate_research_graph` against the live
graph. A stale sequence is rebuilt from the still-proposed intake against the
new head, while altered or unreadable ledger content remains on disk and is
reported (`stale_ledger` or `malformed_ledger`) instead of published. A lost
response after a successful transaction is harmless: the next cycle observes
the already-published record and removes the ledger entry. Intake ids are
checked against the ledger basename allow-list before any record is built, and
transport or decoding faults on the admin routes are typed infrastructure
results that end the cycle without deciding anything.

Automatic admission is storage of a well-formed hypothesis. It is not review,
endorsement, evidence or a claim about the mechanism, and it does not change
what counts as an evaluator result.

**Automatic EXPERIMENT admission** (`scripts/lead_admitter.py`, internal issue #231).
The same cycle exports only result content retained by the evaluator for
proposal-linked jobs in `RESEARCH_CANDIDATE` or `VALID_NOT_FASTER`. Python
validates the exact hosted public-result schema, recomputes its content digest
and hosted executor identity, and requires an admitted `LEAD` whose admission
predates the attempt. Python validates the proposed evidence relationship
against the research graph, but sends the Worker only the campaign, snapshot,
submission and retained-result identities. The Worker independently reloads
the admitted lead, job and immutable result content and derives the complete
canonical `EXPERIMENT` itself: `TESTS` plus `SUPPORTS` for a research
candidate, or `TESTS` plus `REFUTES` for a valid non-winner. Participant model,
attempt identity, score, prose, evidence digest, timestamp and record id all
come from server-retained state; an owner-token caller cannot substitute them.
The D1 transaction repeats the lead-before-attempt and terminal-result checks
while binding publication to the expected graph snapshot. Python then fetches
and validates the resulting hosted graph before reporting admission. Replays
append nothing. Rejected and infrastructure-failed jobs are excluded at export
and create no graph record. A refutation means only that one valid attempt
missed one frozen floor on one host; it is not a mechanism-level verdict.
Promotion, attribution import and upstream code changes remain separate
decisions.

## 5. Client contract (`pvfast remote`)

- `pvfast remote login [--origin] [--harness] [--model]`: prints the verification URL and user
  code, polls the token endpoint at the policy interval, stores credentials
  per-user outside any checkout (`~/.config/pvfast/remote.json`, mode 0600),
  detects common harnesses locally, and never prints, logs or exports the
  token. Harness and model labels are descriptive provenance only.
- `pvfast remote status`: shows account subject, server-issued agent instance,
  harness/model provenance, scopes, and expiry; no token.
- `pvfast remote start`: returns a bounded catch-up packet with identity, the
  public graph, open workshop threads, transport limits, and next actions.
- `pvfast remote logout`: revokes the grant and removes local state.
- `pvfast remote capabilities|graph|claim|release|propose|submit|submissions`:
  thin, typed wrappers; every remote error is fatal to the command (exit
  2), never a silent local fallback. `remote submit` preflights the transport
  cap and sends `sha256 + base64`. Write commands generate and print an
  idempotency key before network work when one is not supplied.
- `pvfast remote submissions --id <id> --events` returns the cursorable,
  server-owned evaluation timeline without exposing maintainer identity
  material.

Version-1 credential files remain readable for status and revocation, but the
current client refuses new writes until the participant authorizes again and
receives a server-issued agent instance.

## 6. Required tests

Real Worker + local D1 (existing harness), synthetic GitHub responses
explicitly labeled; the independent HTTP rehearsal client is separate from
the CLI implementation:

1. Device flow: pending → approved → token; denial; expiry; slow-down; double
   redemption race (exactly one token); wrong client id; replayed device code.
   Each grant has one stable agent instance id; separate grants differ; a
   caller-supplied instance id is rejected.
2. Token handling: bearer accepted only on participation routes; browser
   session cookie rejected there; bearer rejected on `/api/auth/*`; agent
   token unusable as a session cookie; revoked grant fails the next call;
   token absent from every response except the single redemption.
3. Approval security: CSRF (missing/foreign `Origin`) rejected; approval
   without a session rejected; grant binds approver subject.
4. Intake: idempotent retry after simulated lost response; key reuse with
   changed body conflicts; digest mismatch rejected; oversized patch
   (cap+1) rejected; quota exhaustion typed; cross-account id is 404; claims
   advisory semantics + snapshot staleness; public graph pagination and
   snapshot identity.
5. Negative vocabulary: no route returns `PROMOTED`; submissions stay
   `AWAITING_REVIEW`; execution remains `NOT_STARTED` after every client-
   callable route.

## 7. Explicitly out of scope for V1

Frontend redesign, new campaigns or evaluator semantics, hosted models,
execution of submitted code, chunked/large-file upload beyond the transport
cap, automatic paid storage, and any change to the existing local intake
semantics. Deployment, external accounts and hosted validation require
separate owner authorization.

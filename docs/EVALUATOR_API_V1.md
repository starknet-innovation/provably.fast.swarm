# Evaluator API V1

This contract enables the reviewed automatic-evaluation path from internal issue #147.
It does not admit public source, execute a patch, publish a graph record, or
promote a result by itself.

## Principal boundary

The Worker exposes only `https://provably.fast/api/evaluator/*` to the
dedicated Hetzner dispatcher. Requests require `X-Evaluator-Token`, reject any
browser `Origin`, and disappear with `NOT_FOUND` when the independently
provisioned `EVALUATOR_API_SECRET` is absent. The server derives the retained
actor digest from that secret. Callers cannot submit an actor identity.

The secret is assumed to contain at least 32 bytes of independently generated
entropy and to remain outside candidate-visible state. Authentication hashes
both values to fixed-length digests before the explicit comparison loop. This
reduces length and early-mismatch leakage from that loop; it is not a claim
that Web Crypto, JavaScript execution, or the complete HTTP path is formally
constant time. The domain-separated actor digest is a private audit
pseudonym, not a signing key or reusable bearer credential.

The credential grants only these operations:

| Method and path | Operation |
| --- | --- |
| `POST /api/evaluator/claim` | Claim one eligible job with a new attempt and fence |
| `POST /api/evaluator/renew` | Extend the caller's live lease |
| `GET /api/evaluator/jobs/{id}/submission` | Read only the patch assigned to the live lease |
| `POST /api/evaluator/transition` | Append one transition under the live fence |
| `POST /api/evaluator/recover` | Recover one expired lease or terminate exhausted retries |

There is no evaluator route for accounts, consent, arbitrary publication,
campaign selection, policy selection, promotion, merge, or access to another
submission.

## Durable invariants

- Human admission uses `MAINTAINER` and rejection remains terminal
  `REVIEW_REJECTED`. Passing public static preflight uses the automated
  `INTAKE` actor with `PUBLIC_POLICY_ADMISSION` and
  `QUEUED_AFTER_PUBLIC_POLICY`, never a human-review actor or reason.
  Both queue paths require fresh matching evaluator readiness. Static policy
  admission proves neither correctness nor speedup.
- Claiming appends an immutable lease event, assigns a new attempt and fence,
  and appends `BUILDING` in one transaction.
- A partial zero-row claim, transition, renewal, or recovery cannot commit.
  Trigger validation aborts the complete D1 batch when its expected state has
  changed.
- A partial unique index allows one active job for the evaluator principal,
  including concurrent claim requests.
- Scheduling is FIFO within each account and least-recently-served across
  accounts in the single `STANDARD` priority class.
- Lease expiry advances the fence before a job can be claimed again. A stale
  worker cannot append an event or artifact after recovery.
- Recovery retries twice with a fixed one-minute delay, then records
  `INFRASTRUCTURE_FAILED`. It never converts uncertainty into a candidate
  verdict.
- `RESEARCH_CANDIDATE` and `VALID_NOT_FASTER` require a bounded
  `PUBLIC_SANITIZED` artifact produced by the current attempt, owner, and
  fence. Its bytes are content-addressed and the transition is authenticated
  by the evaluator principal in the append-only event log. No independent
  result-signing authority exists in v1, so `signature_reference` must be null.
- Terminal transitions clear the lease. Events, lease events, and artifact
  metadata are append-only.

## Deployment boundary

Migrations `0011_evaluator_leases.sql`, `0012_dispatcher_readiness.sql`, and
`0013_direct_research_candidate.sql` are append-only and must be applied after
a private D1 backup. The first two are already deployed with the evaluator
secret absent. Provision `EVALUATOR_API_SECRET` only after the root-owned fixed
runner, immutable attempt provenance, and private raw record retention pass the
composed rehearsal.
The secret must never enter source, command arguments, logs, issue text,
candidate mounts, or public evidence.

Deploying this API without the secret is an inert control-plane release.
Attempt provenance and private raw-record retention are mandatory parts of the
dispatcher integration and must land before the secret is provisioned or any
genuine job is queued. Deploying this API does not change the public capability truth. `evaluator`,
`publish`, and `execute_submission` remain false until the dispatcher,
hostile-source boundary, terminal production evidence, participant-only
rehearsal, and separately reviewed V2 capability contract exist.

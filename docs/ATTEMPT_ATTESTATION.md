# Attempt Attestation: Threat Model and Artifact Graph

Governing issue: internal issue #15,
Lane 1 blocker 1. Written before the implementation, as the design record the
code is checked against.

## The gap this closes

`decide_promotion` today accepts a campaign as a list of `EvaluationRecord`
values and re-derives every claim it can from retained bytes:

- each artifact's bytes are re-encoded and compared to its recorded bytes;
- each recorded digest is recomputed from the bytes it names;
- each `RunAttempt.executable` is resolved against the evaluator-owned
  `ExecutableStore`;
- each record claiming `VALID` has its receipt re-verified against the pinned
  strict profile.

Every one of those checks is *internal consistency*. None of them is
*provenance*. The pinned statement is identical for every attempt, so all honest
receipts are interchangeable, and `candidate`, `elapsed_ns`, `status`,
`workload` and `profile` are self-hashed: a caller that fabricates them
consistently satisfies every check above.

Concretely, an unauthenticated caller can take one honest receipt, copy it into
six self-consistent records, stage arbitrary bytes as both executables, invent
favourable timings, and obtain `PROMOTED`. The current bar is *"one real proof,
reused"*, not *"each attempt really happened as recorded"*.

This is not hypothetical for long: the CLI lane (internal #13 Lane 2) is precisely a
caller that reconstructs records from stored artifacts. Closing this before that
lane exists is the difference between a latent gap and a reachable one.

## What an attestation adds

A digital signature over canonical, domain-separated bytes, not a digest of
them (see Construction below for exactly why), produced by the evaluator at
the moment it observed the attempt, using a key pinned in evaluator-owned
campaign authorization.

This converts the question from *"are these bytes internally consistent?"* to
*"did the evaluator holding this campaign's key actually observe this
attempt?"*, a question no caller assembling records after the fact can answer
affirmatively without the private key.

### What it does not establish

Stated here because the honest boundary matters more than the mechanism:

1. **It does not prove physical wall-clock accuracy.** The signature
   authenticates *the trusted evaluator's own observation* of `elapsed_ns`. If
   the evaluator's host was contended, or its clock wrong, the signature
   faithfully attests a wrong number. Timing trust still rests on host policy
   and the stability gate, not on cryptography.
2. **It does not prove the executable produced the receipt.** It binds the
   receipt and the executable identity to the *same observed attempt*, which is
   strictly stronger than today, but no proof in this system commits to the
   binary that generated it.
3. **It does not contain candidate code.** That is blocker 2, and no signature
   addresses it: a signed attempt whose descendant escaped is still a signed
   attempt.
4. **It does not make the corpus reachable.** That is blocker 3.
5. **It is not a public-submission trust anchor.** The key is a local evaluator
   key for a controlled pilot. Multi-party or public settings need key custody,
   rotation and revocation this design does not provide.

## Threat model

### Assets

- The promotion decision, and the public claim derived from it.
- The retained attempt record set for a campaign.
- The evaluator signing key.

### Trusted

- The evaluator process and the machine it runs on, for the duration of a
  campaign.
- The pinned strict profile, verifier, workload and statement.
- The `ExecutableStore` contents, as already re-verified.

### Adversaries and capabilities

| Adversary | Capability | Addressed here |
| --- | --- | --- |
| **A1: record author** | Can construct arbitrary `EvaluationRecord` values and call `decide_promotion` (this is the CLI, an agent orchestrator, or anything reading stored artifacts) | **Yes.** Cannot forge an attestation without the key. |
| **A2: receipt reuser** | Holds one genuinely valid receipt from an honest run and wishes to reuse it across records, sides, ordinals or campaigns | **Yes.** Each attestation binds a specific authorization, ordinal, attempt digest and manifest digest; reuse changes at least one and invalidates the signature. |
| **A3: artifact tamperer** | Can edit retained bytes on disk between run and promotion | **Yes.** Any edit changes a digest the signature covers. |
| **A4: candidate process** | Hostile native code inside the attempt, wanting to mint or influence an attestation | **Partly.** The key never enters the candidate's environment (cleared env, no argv, no output-dir write). Not addressed: a candidate achieving arbitrary code execution *as the evaluator user* can read the key from evaluator memory or disk. That is blocker 2's containment problem, and is why this design is scoped to a controlled pilot. |
| **A5: key holder** | The evaluator itself, lying about what it observed | **No, by construction.** The signature authenticates the observation, not its truth. Detecting a dishonest evaluator requires independent replay by another party, which is out of scope for a local pilot. |
| **A6: cross-campaign splicer** | Wants to move a signed attempt from campaign X into campaign Y | **Yes.** The authorization identity is one of the raw fields inside the signed bytes and is compared against `RunAttempt.authorization_id`. |
| **A7: algorithm/domain confuser** | Supplies an attestation with an unknown algorithm, domain, purpose or schema, hoping for a permissive path | **Yes.** All four fail closed; there is no default and no fallback. |

### Explicitly out of scope

- Key custody, rotation, revocation, threshold signing, hardware keys.
- Multi-evaluator agreement or public verifiability.
- Side channels in the signing implementation beyond what the chosen library
  provides.

## Artifact graph

### Before

```text
CampaignAuthorization           (absent: authorization was a bare string)
        │
RunAttempt ──receipt/stdout/stderr/executable/host_facts──▶ retained bytes
        │                                    (digest equality only)
        ▼
ReplayResult ──attempt──▶ digest(RunAttempt bytes)
        │
        ▼
PromotionDecision ──▶ ordered attempt + replay identities

CandidateManifest ──▶ produced, validated at run time, then DISCARDED
```

The manifest is the sharpest omission: `evaluate` checks the candidate's
declared identity and edit surface at run time, then the bytes are dropped, so
replay and promotion cannot re-derive either.

### After

```text
CampaignAuthorization  (tag 9, evaluator-owned)
  authorization_id, signature_algorithm, key_purpose,
  domain, verification_key
        │  identity = digest(canonical bytes)
        │
        ├──────────────────────────────┐
        ▼                              │
AttemptAttestation (tag 10)            │  pins the key that must
  domain, key_purpose,                 │  have signed every attempt
  authorization  ─────────────────────▶┘  in this campaign
  attempt        ──▶ digest(RunAttempt bytes)
  replay         ──▶ digest(ReplayResult bytes)
  candidate_manifest ──▶ digest(retained manifest bytes)   ◀── NEW retention
  signature      ──▶ Ed25519 over the domain-separated framed bytes (raw,
                       no hash applied first; see Construction)
        │
        ▼
verified before replay and before promotion
        │
        ▼
PromotionDecision
  authorization  ──▶ same CampaignAuthorization identity as above  ◀── NEW binding
  baseline_attempts, candidate_attempts ──▶ ordered AttemptIdentity lists
  baseline_replays, candidate_replays   ──▶ ordered ResultIdentity lists
  baseline_attestations,                ──▶ digest(AttemptAttestation bytes),
  candidate_attestations                    ordered to match the attempt
                                             lists above               ◀── NEW binding
```

`RunAttempt` is unchanged. Everything the plan requires the signature to bind
(executable identity, receipt, stdout, stderr, host facts, command, ordinal,
timing, status) is already inside `RunAttempt`, so the digest of its canonical
bytes binds all of it transitively. `ReplayResult` contributes the replay status
and reason code the same way. The manifest is bound directly because it was not
previously retained at all.

Redundant copies of those fields are deliberately **not** duplicated into the
attestation: two places holding the same fact create a disagreement path that
must then be validated, and the transitive binding is exact.

`PromotionDecision` binds the campaign authorization every input record was
checked against, not merely each `RunAttempt`'s free-form `authorization_id`
string. That string is never itself cryptographically bound to a specific
`CampaignAuthorization`; without this field, two decisions produced under
completely different keys but sharing that string would be byte-identical,
and content-addressed traversal starting from a retained decision could not
tell which authorization to check attestations against. One field suffices
rather than a per-attempt list: `decide_promotion` already requires every
input record to share one `authorization_id`, so one authorization already
scopes the whole decision.

It also binds each attempt to its own attestation directly, via
`baseline_attestations`/`candidate_attestations` alongside
`baseline_attempts`/`candidate_attempts`. `authorization` alone names which
key signed every attempt but gives no content-addressed path from an attempt
to the specific signature that authenticated it: a verifier could already
fetch a `RunAttempt` or `ReplayResult` directly by the digest listed in
`baseline_attempts`/`baseline_replays`, but had no equally direct way to
fetch the matching `AttemptAttestation` without an external, undeclared
attempt-to-attestation index. These lists are validated the same way as the
attempt and replay lists: exact length match and pairwise uniqueness across
both sides.

## Construction

- **Algorithm:** Ed25519, `ed25519-dalek` pinned at `=2.2.0`, verified with
  `verify_strict` (rejects non-canonical encodings and small-order/torsion
  components, which plain `verify` permits).
- **Signed message:** Ed25519 signs the domain separator, the schema version,
  and the canonical encoding of the attestation body (signature field omitted)
  **directly**; no external hash is applied before signing. This is
  deliberate, not an omission: Ed25519 (PureEdDSA, RFC 8032) already hashes
  its input internally as part of the algorithm; pre-hashing with SHA-256
  first would not add security margin, and it would silently create a
  *different* verification contract from plain `ed25519_dalek::Signer::sign`/
  `VerifyingKey::verify_strict`, which any implementation checking these
  artifacts must call directly on the framed bytes below to get the same
  result this code does. (RFC 8032 does define a distinct prehashed variant,
  Ed25519ph, with its own domain separation; this is not that variant, and the
  two must never be confused when reproducing this scheme independently.) The
  domain separator leads and includes the schema version and key purpose, so a
  signature is not transferable to another purpose, domain, or schema.
- **Canonical encoding:** the existing artifact codec: fixed field order,
  32 raw bytes per identity, big-endian length-prefixed strings, no maps, no
  optional unknown fields, decode round-trip equality enforced.
- **Key pinning:** the verification key lives only in `CampaignAuthorization`,
  an evaluator-owned artifact. A key arriving by any other route (candidate
  output, an attestation field disagreeing with the authorization, a caller
  argument) is rejected. There is no key discovery.
- **Key handling:** the private key is held by the evaluator process only. It is
  never written into the candidate output directory, never passed in argv, and
  cannot be inherited through the environment, which `run_candidate` clears.

## Fail-closed matrix

| Condition | Result |
| --- | --- |
| Unknown schema version | reject (`UnsupportedSchema`) |
| Unknown signature algorithm | reject |
| Unknown or mismatched domain | reject |
| Unknown or mismatched key purpose | reject |
| Attestation key ≠ authorization key | reject |
| `authorization_id` ≠ attested authorization | reject |
| Signature fails `verify_strict` | reject |
| Attestation absent for a record claiming `VALID` | reject |
| Any bound digest disagrees with retained bytes | reject |

None of these routes to a candidate rejection: they are evaluator-side
integrity failures, so they refuse to produce a decision rather than recording
the candidate as invalid (invariant 3).

## Negative test matrix

Each row is a distinct signed campaign mutated in exactly one way, and must not
promote:

1. receipt copied from another attempt;
2. `elapsed_ns` changed;
3. `candidate` identity changed;
4. `executable` identity changed;
5. candidate manifest bytes changed;
6. manifest declaring an edit surface outside the allowlist;
7. `ordinal` changed;
8. host facts changed;
9. `status` changed;
10. `ReplayResult` changed;
11. `authorization_id` changed;
12. attestation moved to a different campaign authorization;
13. verification key swapped for an attacker key;
14. signature bytes corrupted;
15. signature valid but for a different key purpose or domain;
16. attestation missing entirely.

Plus the positive control, which is the one that makes the rest meaningful: a
genuinely signed campaign must reconstruct and verify from retained bytes alone.

Each negative test must be shown to fail *for the intended reason*: a mutation
that fails an older linkage check proves nothing about the signature.

# Artifact Contract v5

The `provably-fast-artifacts` crate defines the content-addressed boundary
between evaluator configuration, candidate output, replay, and promotion.

An artifact is accepted only when all of these hold:

1. it parses as the expected typed binary schema and artifact tag;
2. its schema version is exactly supported;
3. required identities are lowercase SHA-256 digests;
4. semantic validation succeeds;
5. it has no unknown or trailing bytes;
6. its digest matches the digest expected by the parent artifact.

Artifacts never embed their own digest. Their identity is the SHA-256 digest of
their canonical bytes, held by the parent artifact or evaluator registry. This
avoids circular self-identities.

The format starts with `PVFA`, a one-byte artifact tag, and a big-endian schema
version. Each schema then uses one fixed field order, 32 raw bytes per SHA-256
identity, and big-endian length-prefixed UTF-8 strings and lists. There are no
maps, floats, optional unknown fields, or parser-dependent ordering rules.
Decoding rejects artifacts above 16 MiB, strings above 64 KiB, and lists above
4096 items before allocating from their candidate-controlled lengths.

The schemas cover evaluator profiles, source/toolchain manifests, workloads,
candidates and edit surfaces, submission/build policies, signed build
attestations, verifiers, run attempts, replay results, promotion decisions,
campaign authorizations, and attempt attestations. They carry identities;
later adapters are responsible for constructing and linking the concrete
artifacts.

Each run attempt also binds the executable and host-facts digests, exact command
grammar, measurement boundary, and elapsed nanoseconds. These per-run facts do
not alter the immutable evaluator profile.

A promotion decision binds the campaign authorization every input attempt was
checked against, every ordered baseline and candidate attempt, every
corresponding replay result, every corresponding attempt attestation, the
promotion-policy identity, the measurement boundary, and the exact stability
and speedup thresholds. It requires at least three unique attempts per side.
Ordering is semantic: the replay engine places identities in attempt-ordinal
order, so reordering changes the artifact digest and fails against its
expected identity. The authorization identity names which key every attempt
was checked against, never trusting `RunAttempt`'s own free-form
`authorization_id` string (which is not itself cryptographically bound to a
specific `CampaignAuthorization`); the attestation identities are what then
let an independent verifier fetch the exact signature that authenticated
each attempt directly by digest, the same way the attempt and replay lists
already do, rather than needing an external, undeclared attempt-to-
attestation index.

The ledger also keeps a mutable, campaign-bound decision index. It is not an
artifact and does not change any decision: it records the durable publication
order of content-addressed `PromotionDecision` objects so later readers can
enumerate the complete retained history without scanning the object store.
Fresh authorizations create an explicit empty index. A missing, malformed,
gapped, duplicated, oversized, or cross-campaign index fails closed; every
entry must resolve to retained `PromotionDecision` bytes bound to the same
authorization. Campaign creation, locking, reads, and publication are relative
to stable evaluator-opened directory descriptors, so a path replacement cannot
redirect index mutation outside the ledger. Invalid state is never interpreted
as evidence that no decision was made.

Linkage is deliberately acyclic. A verifier manifest identifies verifier code
only. The evaluator profile then binds that verifier identity together with the
source, toolchain, workload, transcript, and PCS-parameter identities. Putting a
profile identity back into the verifier manifest would create an impossible
content-addressing cycle and is forbidden by the schema.

## Provenance: campaign authorization and attempt attestation

Every schema above is content-addressed, which makes an artifact set
*internally consistent*. It does not make it *authentic*: a caller that
fabricates a whole set consistently satisfies every digest check. Schema v5
adds the two artifacts that close that gap.

A `CampaignAuthorization` is evaluator-owned and pins one Ed25519 verification
key, one key purpose, and one domain for a campaign. It is the only place a
verification key may come from; a key offered by candidate output, by a caller,
or by an attestation that disagrees with the authorization is never consulted.
It carries no secret.

An `AttemptAttestation` is the evaluator's signature over domain-separated
framed bytes binding the campaign authorization, the canonical `RunAttempt`
bytes, the canonical `ReplayResult` bytes, and the retained candidate-manifest
bytes, signed directly, with no hash applied to those framed bytes first (see
`docs/ATTEMPT_ATTESTATION.md`'s Construction section for why: Ed25519 already
hashes its input internally, and an external pre-hash would silently define an
incompatible verification scheme).
Because `RunAttempt` already binds the candidate, executable, receipt, stdout,
stderr, host facts, command, measurement boundary, ordinal, elapsed time and
status, all of those are covered transitively and exactly; they are not
duplicated into the attestation, since two copies of one fact would create a
disagreement to adjudicate. Candidate-manifest bytes are bound directly because
nothing else in the graph referenced them.

Verification is fail-closed on every axis: unknown schema, unknown signature
algorithm, unknown or mismatched domain, unknown or mismatched key purpose, a
key that is not the pinned one, an attestation bound to a different
authorization, and a signature that does not pass strict verification. None of
these routes to a candidate rejection; they are evaluator-side integrity
failures, so no decision is produced at all.

The signature authenticates the trusted evaluator's *observation*. It does not
prove wall-clock accuracy: a signed `elapsed_ns` is what that evaluator
measured, and if its host was contended the signature faithfully attests a
wrong number. The full threat model is `docs/ATTEMPT_ATTESTATION.md`.

`BuildAttestation` applies the same provenance discipline under a distinct
domain and key purpose. Its signature binds the campaign slot, policy,
submission, materialized source tree, logs, containment and cleanup evidence,
terminal build class, and the one content-addressed executable produced by a
successful build. Inputs already committed by the policy and submission are
not duplicated. A completed build requires verified cleanup and exactly one
read-only executable-store object; candidate and infrastructure failures must
not carry an executable. The artifact makes this graph canonical and
verifiable, but does not claim that the still-pending `BuildContained` runner
has enforced it.

This crate does not verify a proof, measure a candidate, or decide promotion.

Schema v1 was never released. It encoded a circular profile/verifier reference.
Schema v2 resolved that cycle but its draft `RunAttempt` layout did not bind the
executable, host facts, command, measurement boundary, or elapsed time. Schema
v3 was the first baseline-package schema, but its draft promotion decision
bound only the first attempt from each repeated campaign. Schema v4 binds the
complete comparison input and policy, but every artifact in it is
self-authenticating only, so a fabricated but consistent campaign satisfies it.
Schema v5 adds campaign authorization and attempt attestation, retains
candidate-manifest bytes so replay can re-derive what a candidate declared,
and makes provenance checkable rather than an assumption about who produced
the bytes. Decoding alone does not establish it: `AttemptAttestation::decode`
runs only structural `validate`, domain and key-purpose exact match, and
rejection of exactly two known-bad verification-key values (all-zero, and the
specific public key an all-zero secret-key seed derives to), never a check
that the bytes are a valid Ed25519 point at all, so a nonzero malformed key
still decodes successfully, let alone an artifact with an arbitrary
signature. That laxness is not a gap in `verify` itself: the attestation's
own key copy is never used to construct a `VerifyingKey` or checked
cryptographically; `verify` uses only the evaluator-owned
`CampaignAuthorization`'s key (which *is* checked with `VerifyingKey::
from_bytes`) and merely compares the attestation's copy against it byte for
byte. Provenance requires the separate, explicit step every promotion
decision takes before trusting a record: verifying the signature against
the campaign's own `CampaignAuthorization` (`AttemptAttestation::verify`,
called from `record_is_self_consistent`), not merely calling `decode`.
Decoders fail closed on all earlier versions, v4 included, rather than
silently reinterpreting their bytes.

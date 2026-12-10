# Attempt reservations

Candidate ordinals are claimed before a worker starts. The claim is a typed,
content-addressed `AttemptReservation` whose digest is stored in the campaign
index. A second process cannot run the same campaign side and ordinal.

One claim has only two legal terminal states:

1. the reservation digest is atomically replaced by a finalized index value
   that names the reservation, the signed attempt attestation, and a second
   evaluator signature binding that exact pair to the campaign side and
   ordinal; or
2. it is atomically replaced by a retained `ReservationFailure` naming the
   reservation, campaign authorization, side, ordinal, status, and reason.

The compare-and-swap uses the exact reservation digest, and successful
finalization retains that digest beside the attestation identity. A stale
process cannot finalize another process's claim, even after the winning attempt
has completed. Reservations and terminal failures are never deleted, reclaimed
by time, or reused. Promotion fails closed while either is present.

Errors observed before `candidate run` produces a signed record are
terminalized as `INFRASTRUCTURE_FAILED` automatically. Once a signed record
exists, retention or index-publication errors leave the reservation unresolved
instead: claiming that no attempt exists would contradict the retained record.
A hard kill or host failure can also leave a reservation unresolved because no
process remains to publish its terminal artifact. Recover those states
explicitly.

Recovery prefers the public `authorization_digest` and `ledger_root` from the
campaign config and then never reads the campaign's private signing key. For
compatibility, a config without this public pin can still recover while its
signing key remains available. Campaigns that need recovery to survive key or
host loss must retain the authorization digest printed by `candidate run` in
their config:

```text
authorization_digest=<64-character campaign authorization SHA-256 digest>
```

```bash
provably-fast --format json reservation show \
  --config /absolute/path/to/campaign.conf \
  --side candidate \
  --ordinal 7

provably-fast --format json reservation fail \
  --config /absolute/path/to/campaign.conf \
  --side candidate \
  --ordinal 7 \
  --reservation <reservation_digest_from_show> \
  --status infrastructure-failed \
  --reason-code worker_process_lost
```

`reservation show` is read-only. `reservation fail` does not make the ordinal
available again; it records why that authorized slot produced no attested
measurement. A concurrent finalizer may win between the two commands, in which
case the second command rejects the now-stale token.

If `candidate run` reports an `attestation_digest`, the attempt already exists.
Never use `reservation fail` for that case. Reattach the exact record:

```bash
provably-fast --format json reservation finalize \
  --config /absolute/path/to/campaign.conf \
  --side candidate \
  --ordinal 7 \
  --reservation <reservation_digest> \
  --attestation <attestation_digest> \
  --finalization <finalization_digest>
```

`reservation finalize` runs the same complete per-record verification used by
promotion: canonical artifact links, evaluator signature, retained executable,
trusted base derivation, typed status/reason pairing, and receipt verification
for records claiming `VALID`. It then verifies the separate finalization
signature over authorization, side, ordinal, reservation, and attestation
before the compare-and-swap. Repeating the same finalized tuple is idempotent;
an unsigned, stale, cross-side, or substituted tuple fails closed.

Historical indexes may contain a bare attestation digest from before signed
reservation finalization existed. Those entries remain readable for legacy
inspection, but they do not authenticate campaign-side membership. Any
directional baseline/candidate comparison must use the strict side-bound read
path, which accepts only the signed finalized tuple above and rejects the bare
form rather than guessing its side. This change introduces that read path as a
reviewed prerequisite; it does not enforce the boundary until the comparison
CLI consumes it.

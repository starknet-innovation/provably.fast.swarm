# `provably-fast-stwo-state-machine-v1`: strict profile design note

Internal issue #1, PR 4. This crate implements the verification contract. It decides
validity, never promotion.

## The finding this crate exists to fix

The upstream example verifier at the pinned commit
`3e233e8fbb4cf2bedd33806960eb6980745f1b32` trusts the prover. In
`crates/examples/src/state_machine/mod.rs`:

| Upstream behaviour | Consequence |
| --- | --- |
| `verify_state_machine(channel, components, proof)` takes no expected statement | The verifier learns what was proved from the artifact it is checking |
| `let pcs_config = proof.stark_proof.config;` then `pcs_config.mix_into(channel)` | The candidate chooses the security parameters, and they are the first thing absorbed |
| `assert_eq!(...)` on the state-machine equation | A mismatched receipt aborts the process instead of returning an error |
| `components` arrive from the caller | Relation and AIR identity are not evaluator-derived |

None of this is a defect in an example, and none of it is a vulnerability in
Stwo. It is disqualifying in a *verification contract*, because each item lets
the party being evaluated choose part of the evaluation. This is the concrete
reason the strict profile exists rather than reusing the example.

## What the strict profile does instead

1. **External statement.** `verify_strict(profile, expected, proof)` receives the
   expected initial and final state from the evaluator. The logup equation is
   evaluated against `expected`, so verification semantics never depend on
   prover data. A receipt carrying a different statement is additionally
   refused with `prover_selected_statement`.
2. **Evaluator-owned configuration, checked before the transcript.** The
   candidate's `PcsConfig` is compared field by field against the profile's, and
   against absolute floors, before any channel operation. A weakened receipt is
   refused while its claimed speedup is still unmeasured.
3. **Canonical identity absorption.** Profile id, workload shape, configuration
   and statement are absorbed, domain-separated and length-prefixed, before
   any other channel operation, on the proving and verifying paths alike. Every
   later Fiat-Shamir challenge therefore depends on them.
4. **Internal reconstruction.** Components and column sizes are built from the
   profile. `stmt0` from the receipt is only ever compared, never used.
5. **Typed outcomes.** Covered structural mismatches yield a typed
   `RejectionReason` with a stable machine-readable code. A residual panic from
   deeper hostile structure is caught and classified `INFRASTRUCTURE_FAILED`,
   never `REJECTED`, because a crash in the evaluator is not evidence about the
   candidate.
6. **Raw-example receipts are not strict-profile receipts.** They never absorbed
   the identity bytes, so their transcript diverges and they cannot verify here.

## Two properties worth stating precisely

**Statement binding is not statement comparison.** Because the statement is
absorbed into the transcript, a receipt cannot be re-aimed at a different
statement even if the carried-statement comparison were removed. The test
`transcript_binds_the_statement_not_just_the_comparison` rewrites
`public_input` to match a different statement and asks about that statement, so
the comparison passes and only the binding rejects.

**Equality and floors do different jobs.** Equality catches substitution against
this profile. Floors catch a future profile revision that would silently weaken
the target while still matching its own receipts. The test
`floors_reject_a_weakened_profile_even_when_config_matches` weakens both sides
together, so equality passes and only the floor refuses.

## Where the rejection lands, and why

The raw-example receipt is rejected with `statement_equation_failed` rather than
inside FRI. Identity absorption changes the channel state, so the lookup
elements drawn during verification differ from the ones the raw prover used, and
the logup equation is the first challenge-dependent check to notice. The test
accepts either that code or `core_verification_failed`, since both express the
same transcript divergence.

## Parameters

The v1 profile uses `pow_bits = 20`, `log_blowup_factor = 1`, and
`n_queries = 96`. Equality and primitive parameter floors are enforced, but
this crate does not convert those values into a concrete security-bit claim.

These are the evaluator's parameters. They are **not** a reproduction of
Starknet's production parameters and this profile makes no production-security
claim.

## Running

```bash
cargo test -p provably-fast-strict-profile --release
```

The suite constructs one shared strict-profile fixture and one raw-example
fixture at `log_n_rows = LOG_N_LANES + 1`, then mutates independent rebuilt
receipts for each vector.

## Non-claims

- Acceptance means "valid under this exact profile and statement". It is not
  promotion: measurement, stability and replay are separate gates.
- This crate does not prove whole-system security, and says nothing about
  Stwo's own security.
- One rejected candidate is not evidence of a production vulnerability.
- No baseline artifact, content addressing, or measurement policy is
  implemented here; those are PR 2, PR 3 and PR 6.

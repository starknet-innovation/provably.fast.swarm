# ML-DSA-87 verifier

**Scheme:** ML-DSA-87 (FIPS 204), lattice-based (module), NIST's level 5: its strongest setting.
**Status:** implemented, written for provably.fast's ML-DSA-87 season as its baseline, with the
account that uses it (`pq-accounts/contracts/src/accounts/ml_dsa_87.cairo`).

`MlDsa87Verifier::verify` is ML-DSA.Verify (FIPS 204, Algorithm 3: the pure variant, with the
empty context string) over this felt encoding:

- the message is the transaction hash, a felt, signed as its 32 big-endian bytes, so
  M' = 0x00 || 0x00 || M;
- the public key (2,592 bytes) and the signature (4,627 bytes) are packed 31 bytes per felt,
  little-endian within each felt, the last felt holding the remainder: 84 and 150 felts. A felt with
  any bit set above its bytes is malformed, so every key and signature has exactly one encoding.

Any FIPS 204 signer makes valid signatures: sign the 32 bytes with an empty context.

## The account's path

A verification from scratch spends most of its gas on work that depends only on the key: tr,
ExpandA's 56 polynomials and the NTT of t1. `MlDsa87Account` does that work once. Its constructor
stores the key; then `fill_cache`, one transaction per part, stores `cache::part(key, index)` for
each of `cache::PARTS` parts (any account may send them, since each part is a public function of
the key). `__validate__` reads every part back and checks the transaction with
`cache::verify_cached`. A part is at most 256 felts, and each setup transaction must fit Starknet's
execution limit.

| Module | FIPS 204 |
|---|---|
| `cache.cairo` | the parts the account stores (tr and NTT(t1 * 2^d), then A_hat row by row) and the check from them |
| `encoding.cairo` | the felt encoding above, and M' |
| `keccak.cairo` | SHAKE-128 and SHAKE-256 (FIPS 202) on the Keccak-f[1600] permutation of this repository's Falcon crate |
| `ntt.cairo` | NTT and inverse NTT (Algorithms 41, 42) with lazy felt252 reduction, and the row product of step 8 |
| `packing.cairo` | pkDecode and sigDecode's unpacking (Algorithms 23, 27), HintBitUnpack's checks (21), UseHint (40), w1Encode (28) |
| `sampling.cairo` | ExpandA with RejNTTPoly (32, 30) and SampleInBall (29) |
| `verify.cairo` | ML-DSA.Verify_internal (8) on M', from scratch or from the key's work, and its external-mu form |

## Tests

- `tests/acvp.cairo`: NIST's ACVP sigVer vectors for ML-DSA-87 (ACVP-Server,
  `gen-val/json-files/ML-DSA-sigVer-FIPS204`): the pure external interface with contexts, the
  internal interface and external mu, 45 cases with NIST's verdicts.
- `tests/felts.cairo`: the felt interface through the account's path on keys from an independent
  signer: valid signatures, tamperings, every malformed encoding, malformed hints, and z at and
  around its norm bound.
- `pq-accounts/contracts/tests/ml_dsa_87.cairo`: the account: its setup, one validation and its
  baseline, and how it answers.

## Current efficiency

| Measurement | L2 gas |
|---|--:|
| one transaction's validation (`bench_validate_ml_dsa_87` minus `bench_baseline_ml_dsa_87`) | 401,268,185 |
| deploying the account and its 9 setup transactions (`bench_setup_ml_dsa_87`) | 2,383,918,128 |

The validation reads 1,667 stored felts (about 39M gas) and runs the rest of Algorithm 8: 16 NTTs,
the 8 x 7 matrix product, SampleInBall, UseHint and the hashing of mu and w1. A verification from
scratch costs about 1.71B gas. Starknet's validation limit is 100M gas.

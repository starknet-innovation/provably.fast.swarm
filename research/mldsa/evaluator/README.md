# ML-DSA-44 evaluator

Scores a patch to the season's ML-DSA-44 verifier (OpenZeppelin's cairo-pq-verifiers at the commit
`../campaign.json` pins, with `../baseline` on top) in Sierra gas, and judges attacks against any
record.

- `mldsa_eval/mldsa44.py` is the reference: FIPS 204's ML-DSA.Verify written from the standard
  alone, checked against every ML-DSA-44 case of NIST's ACVP sigVer vectors (`tests/data`), and the
  felt encoding the Cairo verifier takes.
- `mldsa_eval/signer.py` signs with dilithium-py (pinned by hash in `requirements.txt`), and checks
  each signature with the reference and with dilithium-py's own verifier. With a loosened bound on z
  it makes signatures a correct verifier must reject for their norm alone.
- `mldsa_eval/score.py` applies a patch, runs every check (the fixed boundary vectors: z at and one
  below its norm bound, eighty hints; a zero-t1 key's signature and its c_tilde flips; fresh
  signatures, one over the bound, tamperings, malformed encodings and hints, past breaks), measures the held-out signatures and builds the account with
  mainnet's audited libfuncs. A score above the 100M validation gas cap is still a score, marked
  `fits_validation_cap: false`.
- `mldsa_eval/attack.py` runs one input through a target and the reference and reports a break when
  they disagree; dilithium-py must agree with the reference on the input, or nothing is decided.
- `mldsa_eval/fuzz.py` is the record hammer's screen, `mldsa_eval/hidden.py` makes a season's
  held-out set once on the evaluator host, and `mldsa_eval/job.py` is what the container runs: one
  job in on standard input, its result out on standard output.

The evaluator's Cairo tests live in a package of their own that depends on the candidate's crate, so
the candidate's `#[cfg(test)]` code is never part of what is measured. Any other `cfg` attribute in a
changed file is refused (`PATCH_CONDITIONAL_COMPILATION`).

```bash
python3 -m unittest discover -s tests -t .
```

The repository's tests need no third-party package. `scripts/make_boundary.py` remakes the boundary
vectors and `scripts/lazy_ntt.py` checks the baseline NTT's reduction schedule.

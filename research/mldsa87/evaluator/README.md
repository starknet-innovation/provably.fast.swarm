# ML-DSA-87 evaluator

Scores a patch to the season's ML-DSA-87 verifier (OpenZeppelin's cairo-pq-verifiers at the commit
`../campaign.json` pins, with `../baseline` on top) by what its account pays to validate a
transaction, in Sierra gas, and judges attacks against any record.

- `mldsa87_eval/mldsa87.py` is the reference: FIPS 204's ML-DSA.Verify written from the standard
  alone, checked against every ML-DSA-87 case of NIST's ACVP sigVer vectors (`tests/data`), and the
  felt encoding the Cairo verifier takes.
- `mldsa87_eval/signer.py` signs with dilithium-py (pinned by hash in `requirements.txt`), and
  checks each signature with the reference and with dilithium-py's own verifier. With a loosened
  bound on z it makes signatures a correct verifier must reject for their norm alone.
- `mldsa87_eval/score.py` applies a patch and runs every check through the account's path at the
  crate level (`cache::part` for each part of the key's work, then `cache::verify_cached`): the
  fixed boundary vectors (z at and one below its norm bound, 75 hints), a zero-t1 key's signature
  and its c_tilde flips, fresh signatures, one over the bound, tamperings, malformed encodings and
  hints, past breaks. Then, for each held-out key,
  it deploys `MlDsa87Account`, runs every setup transaction (each must use under 900M gas, 90% of
  Starknet's execution limit) and measures `__validate__` on the held-out signatures: the score is
  its mean. It also builds the account with mainnet's audited libfuncs. A score above the 100M
  validation gas cap is still a score, marked `fits_validation_cap: false`; `setup_l2_gas` is what
  deploying and setting up an account costs.
- `mldsa87_eval/attack.py` runs one input through a target's account path and the reference and
  reports a break when they disagree; dilithium-py must agree with the reference on the input, or
  nothing is decided.
- `mldsa87_eval/fuzz.py` is the record hammer's screen, `mldsa87_eval/hidden.py` makes a season's
  held-out set once on the evaluator host, and `mldsa87_eval/job.py` is what the container runs:
  one job in on standard input, its result out on standard output.

The evaluator's Cairo tests replace the account package's own tests (`pq-accounts/contracts/tests`)
and use the candidate's crate as a dependency, so the candidate's `#[cfg(test)]` code is never part
of what is measured. Any other `cfg` attribute in a changed file is refused
(`PATCH_CONDITIONAL_COMPILATION`).

```bash
python3 -m unittest discover -s tests -t .
```

The repository's tests need no third-party package. `../scripts/make_boundary.py` remakes the
boundary vectors and `../scripts/gen_tests.py` the baseline's tests.

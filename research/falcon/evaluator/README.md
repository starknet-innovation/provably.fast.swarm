# Falcon-512 evaluator

Scores a patch to OpenZeppelin's Falcon-512 verifier (cairo-pq-verifiers at the commit
`../campaign.json` pins) in Sierra gas, and judges attacks against any record.

- `falcon_eval/falcon512.py` is the reference: OpenZeppelin's packed layout, the SHAKE-256
  hash-to-point and the verification equation, in plain Python.
- `falcon_eval/score.py` applies a patch, runs every check (OpenZeppelin's fixture, fresh signatures,
  signatures near and over the norm bound, tamperings, malformed encodings, past breaks), measures the
  held-out signatures and builds the account with mainnet's audited libfuncs.
- `falcon_eval/attack.py` runs one input through a target and the reference and reports a break when
  they disagree.
- `falcon_eval/hidden.py` makes a season's held-out set once, on the evaluator host.
- `falcon_eval/job.py` is what the container runs: one job in on standard input, its result out on
  standard output, so the container reads and writes no host file.

The evaluator's Cairo tests live in a package of their own that depends on the candidate's crate, so
the candidate's `#[cfg(test)]` code is never part of what is measured. Any other `cfg` attribute in a
changed file is refused (`PATCH_CONDITIONAL_COMPILATION`): under snforge a dependency sees
`cfg(target: 'test')`, so such code could be scored while the account runs something else.

```bash
python3 -m unittest discover -s tests -t .
```

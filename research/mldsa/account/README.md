# What a quantum-safe account pays per transaction

The ML-DSA-44 season scores `MlDsa44Verifier::verify(message_hash, public_key, signature)`: the key
arrives with every call, so every call rebuilds its expanded matrix (ExpandA, 16 polynomials of
SHAKE-128 output) and its hash tr. An account's key never changes. `MlDsa44CachedAccount` computes
both once, in its constructor, stores them, and checks each transaction's signature from them with
the record's own code. Falcon-512's account has no such step: it adds a fixed overhead (reading the
key, the transaction's details) to the verifier.

`measure.py` measures both, from scratch:

1. builds the season's baseline commit (`research/mldsa/scripts/baseline.py`) and applies the
   record's patch from provably.fast;
2. adds the account and its tests from `cairo/`;
3. splits the record's verification into the work that depends only on the key and the rest;
4. deploys the cached account and runs its `__validate__`, beside the account that verifies from
   scratch;
5. runs every case of the verifier's felt tests through the cached path;
6. builds the cached account with mainnet's audited libfuncs and checks the gateway's class limits;
7. measures Falcon-512's account overhead (`__validate__` minus the verifier, same key and
   signature), and Falcon-1024's on that season's baseline commit.

It writes `research/discovery/site/data/pq-accounts.json`, which postquantum.provably.fast reads.

```
python3 research/mldsa/account/measure.py --work EMPTY_DIR
```

It needs network (OpenZeppelin's repository and provably.fast), scarb and snforge, and takes about a
minute. `cairo/cache.cairo` calls the record's own functions, so it follows the layout of the record
it was written for (`RECORD` in `measure.py`); a later record may rename them, and then the build
stops until `cache.cairo` follows.

On the record of 22 October 2026, `mj_eed20939` (174,783,026 gas):

| | Sierra gas |
| --- | --- |
| The record's verification, from scratch | 175,004,811 |
| Of it, work that depends only on the key | 153,179,283 |
| `__validate__`, cached account | 45,776,248 |
| `__validate__`, account verifying from scratch | 177,576,571 |
| Creating the cached account, once | 377,112,933 |
| Falcon-512's account overhead | 1,833,370 |
| Falcon-1024's account overhead | 3,333,280 |

The cached account builds to 79,664 CASM felts and a 4,056,437-byte class, close to the gateway's
81,920 and 4,089,446: a record that grows the verifier's code may no longer fit an account.

Deploy the cached account through a factory or the Universal Deployer, from an account that already
exists: the constructor's one-time work runs in execution. Storing the expanded matrix changes
nothing about what is accepted, since it is a public function of the key. The record is
contest code, attacked and fuzzed by provably.fast but not audited.

Files: `measure.py`, `cairo/cache.cairo` (precompute and the cached check), `cairo/ml_dsa_44_cached.cairo`
(the account), `cairo/fit_split.cairo`, `cairo/fit_account.cairo`, `cairo/fit_falcon.cairo`,
`cairo/fit_falcon1024.cairo` and `cairo/felts_cached_head.cairo` (the tests).

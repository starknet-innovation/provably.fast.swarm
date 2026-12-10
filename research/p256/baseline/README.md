# P-256 signature verification on Starknet

The baseline of provably.fast's P-256 season. `crates/p256_verify` checks an ECDSA signature over
P-256 (secp256r1, FIPS 186-5) with Starknet's secp256r1 syscalls. `accounts` holds `P256Account`,
whose `__validate__` checks each transaction's signature on its hash with it, and `StarkAccount`,
the same account on Starknet's own curve.

A patch may change or add `.cairo` files under `crates/p256_verify/src/` and nothing else.

The score is the Sierra gas of `P256Account.__validate__`: a test that deploys the account, sets
the transaction's hash and signature and calls `__validate__`, minus the same test without the
call, averaged over 16 held-out signatures under 8 keys. Every check must pass first.

`p256_verify::verify::verify(e, x, y, r, s)` accepts when r and s are in [1, n - 1], (x, y) is a
point of the curve (both coordinates below p, on the curve, not the point at infinity),
R = u1 G + u2 Q with u1 = e / s and u2 = r / s mod n is not the point at infinity, and
x(R) mod n == r. Both s and n - s verify: there is no low-s rule.

The account uses the transaction hash as e, as it is. The key and the signature are 4 felts each,
every u256 as two felts of 128 bits, low first: `[x.low, x.high, y.low, y.high]` and
`[r.low, r.high, s.low, s.high]`. A felt at or above 2^128 is refused.

```bash
snforge test -p p256_verify     # Wycheproof's vectors and the edge cases
snforge test -p p256_accounts   # both accounts, deployed
```

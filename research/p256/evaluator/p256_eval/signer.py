"""P-256 keys and signatures in the season's felt encoding.

The evaluator signs with the reference's own signer (`p256.sign_digest`, FIPS 186-5's signature
generation with a fresh secret nonce), the transaction hash as the digest. Each signature is
re-checked with `p256.verify_felts` before use, so a signing slip can never become an expected
verdict. Keys and nonces come from the system's randomness, or from a seeded `rng` where the same
inputs must come out every time (the baseline's generated tests).
"""
from __future__ import annotations

import random
from dataclasses import dataclass

from . import p256 as P


@dataclass(frozen=True)
class Key:
    secret: int
    public_key: list[int]


@dataclass(frozen=True)
class Signed:
    message: int
    public_key: list[int]
    signature: list[int]


class P256Signer:
    def __init__(self, rng: random.Random | None = None):
        self.rng = rng

    def keygen(self) -> Key:
        secret, (x, y) = P.keygen(self.rng)
        return Key(secret, P.key_felts(x, y))

    def sign(self, key: Key, message: int) -> Signed:
        signature = P.signature_felts(*P.sign_digest(message, key.secret, self.rng))
        if not P.verify_felts(message, key.public_key, signature).valid:
            raise AssertionError("the signer made a signature the reference rejects")
        return Signed(message, key.public_key, signature)

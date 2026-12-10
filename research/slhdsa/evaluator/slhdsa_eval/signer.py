"""SLH-DSA-SHAKE-128s keys and signatures in the season's felt encoding.

The evaluator signs with the reference's own signer (`slhdsa128s.sign`, hedged with fresh randomness),
which agrees with NIST's ACVP signing vectors and with OpenSSL's SLH-DSA in both directions (see
tests/test_slhdsa128s.py). Each signature is re-checked with `slhdsa128s.verify_felts` before use, so
a signing slip can never become an expected verdict.
"""
from __future__ import annotations

from dataclasses import dataclass

from . import slhdsa128s as S


@dataclass(frozen=True)
class Key:
    secret: bytes
    public_key: list[int]


@dataclass(frozen=True)
class Signed:
    message: int
    public_key: list[int]
    signature: list[int]


class SlhSigner:
    def keygen(self) -> Key:
        secret, public = S.keygen()
        return Key(secret, S.pack_felts(public))

    def sign(self, key: Key, message: int) -> Signed:
        signature = S.pack_felts(S.sign(S.message_bytes(message), key.secret))
        if not S.verify_felts(message, key.public_key, signature).valid:
            raise AssertionError("the signer made a signature the reference rejects")
        return Signed(message, key.public_key, signature)

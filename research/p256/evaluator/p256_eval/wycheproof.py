"""Wycheproof's ecdsa_secp256r1_sha256 vectors (tests/data, with their source in its README): the
signatures read as DER allows them and nothing looser, the SHA-256 digests, and the cases the
vectors give in the account's format.
"""
from __future__ import annotations

import hashlib
import json
import random
from dataclasses import dataclass
from pathlib import Path

from . import p256 as P

DATA = Path(__file__).resolve().parent.parent / "tests" / "data" / "ecdsa_secp256r1_sha256_test.json"


@dataclass(frozen=True)
class Vector:
    tc_id: int
    comment: str
    flags: tuple[str, ...]
    digest: int                         # SHA-256 of the message, as an integer
    x: int
    y: int
    signature: tuple[int, int] | None   # (r, s) from a DER encoding, or None when it is not DER
    valid: bool                         # Wycheproof's verdict


def _length(data: bytes, i: int) -> tuple[int, int] | None:
    """A DER length at data[i]: the short form below 128, else the shortest long form."""
    if i >= len(data):
        return None
    first = data[i]
    if first < 0x80:
        return first, i + 1
    count = first & 0x7F
    body = data[i + 1:i + 1 + count]
    if count == 0 or count > 4 or len(body) != count or body[0] == 0:
        return None
    value = int.from_bytes(body, "big")
    return (value, i + 1 + count) if value >= 0x80 else None


def _integer(data: bytes, i: int) -> tuple[int, int] | None:
    """A non-negative DER INTEGER at data[i], in its shortest encoding."""
    if i >= len(data) or data[i] != 0x02:
        return None
    got = _length(data, i + 1)
    if got is None:
        return None
    size, start = got
    body = data[start:start + size]
    if size == 0 or len(body) != size or body[0] & 0x80:
        return None
    if size > 1 and body[0] == 0 and not body[1] & 0x80:
        return None
    return int.from_bytes(body, "big"), start + size


def der_signature(data: bytes) -> tuple[int, int] | None:
    """(r, s) from a DER SEQUENCE of two INTEGERs, or None for anything DER does not allow: another
    tag, an indefinite or longer length than needed, a negative or padded integer, trailing bytes."""
    if not data or data[0] != 0x30:
        return None
    got = _length(data, 1)
    if got is None or got[1] + got[0] != len(data):
        return None
    first = _integer(data, got[1])
    second = first and _integer(data, first[1])
    if not second or second[1] != len(data):
        return None
    return first[0], second[0]


def load(path: Path = DATA) -> list[Vector]:
    data = json.loads(path.read_text())
    out: list[Vector] = []
    for group in data["testGroups"]:
        x, y = int(group["publicKey"]["wx"], 16), int(group["publicKey"]["wy"], 16)
        for test in group["tests"]:
            digest = int.from_bytes(hashlib.sha256(bytes.fromhex(test["msg"])).digest(), "big")
            out.append(Vector(test["tcId"], test["comment"], tuple(test["flags"]), digest, x, y,
                              der_signature(bytes.fromhex(test["sig"])), test["result"] == "valid"))
    return out


def decodable(vectors: list[Vector]) -> list[Vector]:
    """The vectors whose signature is DER with r and s below 2^256, so u256 values, one per
    distinct (digest, key, r, s): what the Cairo verifier can be asked."""
    seen: set[tuple[int, int, int, int, int]] = set()
    out = []
    for vector in vectors:
        if vector.signature is None or max(vector.signature) >= 1 << 256:
            continue
        key = (vector.digest, vector.x, vector.y, *vector.signature)
        if key not in seen:
            seen.add(key)
            out.append(vector)
    return out


def account_input(vector: Vector) -> tuple[int, list[int], list[int]]:
    """A decodable vector as the account's (message, key, signature), with Wycheproof's verdict.

    The account's digest is a felt, and only two of these vectors' SHA-256 digests are, so the rest
    move to the digest's leftmost 251 bits, e = digest >> 5, and keep what the vector is about.
    When r and s are in range and the key is a point, r, s and R = u1 G + u2 Q stay, and the key is
    re-derived as Q = r^-1 (s R - e G), so the vector meets the same R (a large x, the point at
    infinity, a near miss of r) with the same r and s (their size, their inverse, u2). Otherwise
    the key, r and s stay, out of range or off the curve as they were."""
    r, s = vector.signature
    if vector.digest < P.FELT_PRIME:
        return vector.digest, P.key_felts(vector.x, vector.y), P.signature_felts(r, s)
    e = vector.digest >> 5
    key = (vector.x, vector.y)
    if 1 <= r < P.N and 1 <= s < P.N and P.is_valid_key(vector.x, vector.y):
        u1, u2 = P.scalars(vector.digest, r, s)
        point = P.mul_add(u1, u2, key)
        moved = P.mul(pow(r, -1, P.N), P.add(P.mul(s, point), P.neg(P.mul(e, P.G))))
        if moved is not None:
            key = moved
    return e, P.key_felts(*key), P.signature_felts(r, s)


def signed_under(x: int, y: int, rng: random.Random) -> tuple[int, int, int]:
    """A valid (e, r, s) with e a felt under the key (x, y), whose secret nobody here knows: random
    u1 and u2 give R = u1 G + u2 Q, r = x(R) mod n, s = r / u2 and e = u1 s, kept when e is a felt
    (about one try in 32)."""
    while True:
        u1, u2 = rng.randrange(1, P.N), rng.randrange(1, P.N)
        point = P.mul_add(u1, u2, (x, y))
        if point is None or point[0] % P.N == 0:
            continue
        r = point[0] % P.N
        s = r * pow(u2, -1, P.N) % P.N
        e = u1 * s % P.N
        if e < P.FELT_PRIME:
            return e, r, s


def special_keys(vectors: list[Vector]) -> list[tuple[int, int]]:
    """The distinct keys of the vectors about the key itself (EdgeCasePublicKey: small, large, many
    trailing zeros or ones) or about how it meets G in u1 G + u2 Q (PointDuplication,
    EdgeCaseShamirMultiplication), whose point re-deriving the key would lose."""
    flags = {"EdgeCasePublicKey", "PointDuplication", "EdgeCaseShamirMultiplication"}
    return list(dict.fromkeys((v.x, v.y) for v in vectors if flags & set(v.flags)))

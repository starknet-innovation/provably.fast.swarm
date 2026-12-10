"""ECDSA over P-256 (secp256r1), the reference the P-256 evaluator judges against.

Written from FIPS 186-5 (Section 6.4.1, signature generation; Section 6.4.2, signature
verification) and SP 800-186 (Section 3.2.1.3, the curve) alone, in plain Python with no
third-party package. It agrees with every case of Wycheproof's ecdsa_secp256r1_sha256 vectors kept
in tests/data. `verify_digest` is the check over integers; `verify_felts` is the same check over
the Starknet encoding the challenge's account takes:

- the message is the transaction hash, a felt, used as the digest e as it is: no hashing (a felt
  is below n, so e mod n is e);
- the public key (x, y) and the signature (r, s) are 4 felts each, every u256 as two felts of 128
  bits, low first: [x.low, x.high, y.low, y.high] and [r.low, r.high, s.low, s.high]. A felt at or
  above 2^128 is malformed, so every key and signature has one encoding.

A signature is valid when r and s are in [1, n - 1], the key is a point of the curve (both
coordinates below p, on the curve, so not the point at infinity, which has no coordinates),
R = u1 G + u2 Q is not the point at infinity and x(R) mod n == r. Both s and n - s are valid:
there is no low-s rule.

Signing is here too, for the evaluator's own keys and signatures; the challenge scores
verification.
"""
from __future__ import annotations

import random
from dataclasses import dataclass

P = 2**256 - 2**224 + 2**192 + 2**96 - 1
A = P - 3
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
G = (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
     0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)
FELT_PRIME = 2**251 + 17 * 2**192 + 1
WORD = 1 << 128
KEY_FELTS = 4
SIG_FELTS = 4

# Affine points are (x, y) tuples and the point at infinity is None. The arithmetic runs in
# Jacobian coordinates (X, Y, Z), x = X / Z^2 and y = Y / Z^3, with Z = 0 for infinity.
Point = tuple[int, int] | None
_INFINITY = (1, 1, 0)


def on_curve(x: int, y: int) -> bool:
    return (y * y - (x * x * x + A * x + B)) % P == 0


def is_valid_key(x: int, y: int) -> bool:
    """FIPS 186-5's public key validity for P-256 (cofactor 1): both coordinates below p and the
    point on the curve. (0, 0) is not on the curve (b is not 0)."""
    return 0 <= x < P and 0 <= y < P and on_curve(x, y)


def _jacobian(point: Point) -> tuple[int, int, int]:
    return _INFINITY if point is None else (point[0], point[1], 1)


def _affine(point: tuple[int, int, int]) -> Point:
    x, y, z = point
    if z == 0:
        return None
    inverse = pow(z, -1, P)
    square = inverse * inverse % P
    return x * square % P, y * square * inverse % P


def _double(point: tuple[int, int, int]) -> tuple[int, int, int]:
    x, y, z = point
    if z == 0 or y == 0:
        return _INFINITY
    yy, zz = y * y % P, z * z % P
    s = 4 * x * yy % P
    m = 3 * (x - zz) * (x + zz) % P  # 3 x^2 + a z^4 with a = -3
    x3 = (m * m - 2 * s) % P
    return x3, (m * (s - x3) - 8 * yy * yy) % P, 2 * y * z % P


def _add(one: tuple[int, int, int], two: tuple[int, int, int]) -> tuple[int, int, int]:
    x1, y1, z1 = one
    x2, y2, z2 = two
    if z1 == 0:
        return two
    if z2 == 0:
        return one
    z1z1, z2z2 = z1 * z1 % P, z2 * z2 % P
    u1, u2 = x1 * z2z2 % P, x2 * z1z1 % P
    s1, s2 = y1 * z2 * z2z2 % P, y2 * z1 * z1z1 % P
    h, r = (u2 - u1) % P, (s2 - s1) % P
    if h == 0:
        return _double(one) if r == 0 else _INFINITY
    hh = h * h % P
    hhh, v = h * hh % P, u1 * hh % P
    x3 = (r * r - hhh - 2 * v) % P
    return x3, (r * (v - x3) - s1 * hhh) % P, z1 * z2 * h % P


def add(one: Point, two: Point) -> Point:
    return _affine(_add(_jacobian(one), _jacobian(two)))


def neg(point: Point) -> Point:
    return None if point is None else (point[0], (-point[1]) % P)


def mul(k: int, point: Point) -> Point:
    """k * point, for any integer k (taken mod n, the order of every point but infinity)."""
    k %= N
    out, base = _INFINITY, _jacobian(point)
    for bit in bin(k)[2:] if k else "":
        out = _double(out)
        if bit == "1":
            out = _add(out, base)
    return _affine(out)


def mul_add(u1: int, u2: int, q: Point) -> Point:
    """u1 G + u2 Q with one pass over the bits of both (Shamir's trick)."""
    table = {(0, 1): _jacobian(q), (1, 0): _jacobian(G)}
    table[(1, 1)] = _add(table[(1, 0)], table[(0, 1)])
    out = _INFINITY
    for i in range(max(u1.bit_length(), u2.bit_length()) - 1, -1, -1):
        out = _double(out)
        bits = ((u1 >> i) & 1, (u2 >> i) & 1)
        if bits != (0, 0):
            out = _add(out, table[bits])
    return _affine(out)


def lift_x(x: int, odd: bool) -> Point:
    """The point with this x and a y of the given parity, or None if x is no point's (p is 3 mod 4,
    so a square root is a power)."""
    if not 0 <= x < P:
        return None
    alpha = (x * x * x + A * x + B) % P
    y = pow(alpha, (P + 1) // 4, P)
    if y * y % P != alpha:
        return None
    return x, (y if y % 2 == odd else (P - y) % P)


@dataclass(frozen=True)
class Verdict:
    valid: bool
    reason: str


def scalars(e: int, r: int, s: int) -> tuple[int, int]:
    """Steps 4 and 5: w = s^-1, u1 = e w and u2 = r w, all mod n."""
    w = pow(s, -1, N)
    return e * w % N, r * w % N


def verify_digest(e: int, x: int, y: int, r: int, s: int) -> Verdict:
    """FIPS 186-5, Section 6.4.2, over a digest of at most 256 bits (n's length, so e is the whole
    digest). The reason is VALID, SCALAR_OUT_OF_RANGE, INVALID_PUBLIC_KEY, R_AT_INFINITY or
    R_MISMATCH."""
    if not 0 <= e < 1 << 256:
        raise ValueError("a P-256 digest is at most 256 bits")
    if not (1 <= r < N and 1 <= s < N):
        return Verdict(False, "SCALAR_OUT_OF_RANGE")
    if not is_valid_key(x, y):
        return Verdict(False, "INVALID_PUBLIC_KEY")
    u1, u2 = scalars(e, r, s)
    point = mul_add(u1, u2, (x, y))
    if point is None:
        return Verdict(False, "R_AT_INFINITY")
    if point[0] % N != r:
        return Verdict(False, "R_MISMATCH")
    return Verdict(True, "VALID")


def keygen(rng: random.Random | None = None) -> tuple[int, tuple[int, int]]:
    """A secret d in [1, n - 1] and its public key d G."""
    d = (rng or random.SystemRandom()).randrange(1, N)
    return d, mul(d, G)


def sign_digest(e: int, d: int, rng: random.Random | None = None) -> tuple[int, int]:
    """FIPS 186-5, Section 6.4.1, with a fresh secret nonce k from `rng`: r = x(k G) mod n and
    s = k^-1 (e + r d) mod n, again with another k while r or s is 0."""
    rng = rng or random.SystemRandom()
    while True:
        k = rng.randrange(1, N)
        r = mul(k, G)[0] % N
        s = pow(k, -1, N) * (e + r * d) % N
        if r and s:
            return r, s


def split(value: int) -> list[int]:
    """A u256 as two felts of 128 bits, low first."""
    return [value % WORD, value // WORD]


def key_felts(x: int, y: int) -> list[int]:
    return split(x) + split(y)


def signature_felts(r: int, s: int) -> list[int]:
    return split(r) + split(s)


def unpack(felts: list[int]) -> tuple[int, int] | None:
    """Two u256 from 4 felts of 128 bits, or None when there are not 4 or one is out of range."""
    if len(felts) != 4 or not all(isinstance(f, int) and 0 <= f < WORD for f in felts):
        return None
    return felts[0] + felts[1] * WORD, felts[2] + felts[3] * WORD


def verify_felts(message_hash: int, public_key: list[int], signature: list[int]) -> Verdict:
    """The challenge's check over felts: what the account must answer. The reason is VALID,
    MESSAGE_NOT_A_FELT, MALFORMED_ENCODING or one of verify_digest's."""
    if not isinstance(message_hash, int) or not 0 <= message_hash < FELT_PRIME:
        return Verdict(False, "MESSAGE_NOT_A_FELT")
    key, sig = unpack(list(public_key)), unpack(list(signature))
    if key is None or sig is None:
        return Verdict(False, "MALFORMED_ENCODING")
    return verify_digest(message_hash, *key, *sig)


def verify_work(message_hash: int, public_key: list[int], signature: list[int]) -> int | None:
    """The point additions a binary double-and-add makes for u1 G + u2 Q, the bits set in u1 and
    in u2, valid or not, or None when the input is refused before them (a malformed encoding, r
    or s out of range, a key off the curve). The 256 doublings are fixed, so this is the work an
    input can ask of a verifier: an honest signature's scalars are uniform, about 256 bits set in
    all, and the most is 510 (u1 = u2 = 2^256 - 2^224 - 1)."""
    verdict = verify_felts(message_hash, public_key, signature)
    if verdict.reason in ("MESSAGE_NOT_A_FELT", "MALFORMED_ENCODING", "SCALAR_OUT_OF_RANGE",
                          "INVALID_PUBLIC_KEY"):
        return None
    r, s = unpack(list(signature))
    u1, u2 = scalars(message_hash, r, s)
    return bin(u1).count("1") + bin(u2).count("1")

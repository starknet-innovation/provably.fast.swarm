"""Falcon-512 as OpenZeppelin's cairo-pq-verifiers encodes it, in plain Python.

This is the reference the evaluator judges against: the packed public key and signature layout
of `Falcon512ShakeVerifier` (hint variant), the standard SHAKE-256 hash-to-point of the Falcon
round-3 specification, and the verification equation with its norm bound.

Layout, from OpenZeppelin's `scripts/gen_falcon_fixture.py` (MIT):
- public key: 29 felts, the NTT-domain key h_ntt packed base q, nine coefficients per 128-bit
  half, the last felt holding eight;
- signature: packed s1 (29 felts) || salt as two 20-byte little-endian halves || packed
  mul_hint = s1 * h (29 felts);
- message: one felt, absorbed as its 32 little-endian bytes after the 40-byte salt.

The NTT follows falcon.py's (github.com/tprest/falcon.py, MIT) evaluation order. Every root list
it uses follows from the even entries of its n = 512 list: odd entries are their negations, and
the list for n / 2 holds the squares of the even entries for n.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass

Q = 12289
N = 512
SIG_BOUND = 34_034_726
PUBKEY_FELTS = 29
SIG_FELTS = 60
SALT_BYTES = 40
SALT_HALF_LIMIT = 1 << 160
FELT_PRIME = 2**251 + 17 * 2**192 + 1
WORDS_PER_BLOCK = 68  # one SHAKE-256 rate block of 136 bytes, read as 16-bit words
ACCEPT_BELOW = 5 * Q

# falcon.py's roots_dict_Zq[512][0::2]; see the module docstring.
_ROOTS_512_EVEN = (
    3957, 2839, 2127, 151, 431, 1579, 5906, 2505, 1323, 2766, 52, 3174, 6055, 3336, 677, 5874,
    4169, 3127, 5241, 2920, 1010, 5468, 787, 3482, 1321, 192, 4912, 2049, 4698, 5057, 4780, 3445,
    1956, 5009, 6008, 885, 3532, 1003, 58, 241, 975, 4212, 2844, 3438, 1105, 142, 5681, 3477,
    2302, 605, 4213, 504, 5886, 4782, 5594, 3029, 421, 4080, 6068, 3602, 6077, 4624, 3263, 3600,
    4948, 6137, 400, 1728, 5862, 6136, 5415, 3643, 56, 3199, 5206, 5529, 3565, 654, 1987, 1702,
    3988, 468, 316, 382, 3710, 6093, 5446, 5339, 973, 1254, 1359, 5435, 2033, 3998, 3879, 1922,
    3860, 5445, 4536, 1050, 3818, 6118, 1190, 2683, 3789, 147, 5456, 4449, 4749, 5537, 4789, 4467,
    1018, 5925, 1041, 3514, 2344, 1278, 5574, 1973, 4324, 4916, 4075, 5315, 5079, 3262, 522, 2169,
    1200, 5184, 2555, 6122, 5297, 6119, 3956, 1360, 1962, 1594, 5961, 5106, 4298, 3329, 168, 2692,
    4049, 3728, 1159, 5990, 948, 1146, 1404, 325, 5766, 652, 295, 6099, 2919, 3762, 4016, 4077,
    6065, 835, 3570, 4240, 4046, 709, 3150, 1319, 1058, 4079, 922, 441, 4322, 1958, 2078, 1112,
    3834, 5257, 4433, 5919, 5486, 3054, 1747, 3123, 2948, 2503, 5782, 1566, 64, 3656, 2459, 683,
    1293, 4737, 5429, 4774, 5908, 453, 418, 3772, 3991, 3969, 2767, 156, 2281, 5876, 5333, 2031,
    3963, 576, 2447, 6142, 2051, 1954, 1805, 2882, 3529, 3434, 2908, 218, 3030, 4115, 1843, 2361,
    3202, 4493, 2057, 5369, 1512, 350, 1815, 5383, 49, 1263, 5915, 1483, 1489, 2500, 5942, 1583,
    1693, 3009, 174, 723, 2738, 5868, 5735, 2655, 3315, 426, 4754, 1858, 1975, 3757, 2925, 347,
)


def _root_lists() -> dict[int, list[int]]:
    lists: dict[int, list[int]] = {}
    evens = list(_ROOTS_512_EVEN)
    n = N
    while n >= 2:
        lists[n] = [x for e in evens for x in (e, (-e) % Q)]
        evens = [pow(e, 2, Q) for e in evens[0::2]]
        n //= 2
    return lists


_ROOTS = _root_lists()
_INV2 = pow(2, Q - 2, Q)


def ntt(f: list[int]) -> list[int]:
    """falcon.py's NTT of a polynomial in Z_q[x]/(x^n + 1), n a power of two."""
    n = len(f)
    if n == 2:
        w = _ROOTS[2][0]
        return [(f[0] + w * f[1]) % Q, (f[0] - w * f[1]) % Q]
    f0, f1 = ntt(f[0::2]), ntt(f[1::2])
    w = _ROOTS[n]
    out = [0] * n
    for i in range(n // 2):
        t = w[2 * i] * f1[i]
        out[2 * i] = (f0[i] + t) % Q
        out[2 * i + 1] = (f0[i] - t) % Q
    return out


def intt(f_ntt: list[int]) -> list[int]:
    """The inverse of `ntt`."""
    n = len(f_ntt)
    w = _ROOTS[n]
    if n == 2:
        inv_w = pow(w[0], Q - 2, Q)
        return [(_INV2 * (f_ntt[0] + f_ntt[1])) % Q, (_INV2 * (f_ntt[0] - f_ntt[1]) * inv_w) % Q]
    f0 = [(_INV2 * (f_ntt[2 * i] + f_ntt[2 * i + 1])) % Q for i in range(n // 2)]
    f1 = [(_INV2 * (f_ntt[2 * i] - f_ntt[2 * i + 1]) * pow(w[2 * i], Q - 2, Q)) % Q
          for i in range(n // 2)]
    a, b = intt(f0), intt(f1)
    out = [0] * n
    out[0::2], out[1::2] = a, b
    return out


def pack_512(values: list[int]) -> list[int]:
    """Base-q packing, as packing.cairo reads it: felt = pack9(lo) + 2^128 * pack9(hi)."""
    if len(values) != N or not all(0 <= v < Q for v in values):
        raise ValueError("pack_512 needs 512 coefficients in [0, q)")

    def half(chunk: list[int]) -> int:
        acc = 0
        for c in reversed(chunk):
            acc = acc * Q + c
        return acc

    felts = [half(values[18 * j:18 * j + 9]) + (half(values[18 * j + 9:18 * j + 18]) << 128)
             for j in range(28)]
    felts.append(half(values[504:512]))
    return felts


def unpack_512(felts: list[int]) -> list[int] | None:
    """The inverse of `pack_512`, or None for any non-canonical or out-of-range encoding."""
    if len(felts) != PUBKEY_FELTS:
        return None
    values: list[int] = []
    for j, felt in enumerate(felts):
        if not 0 <= felt < FELT_PRIME:
            return None
        lo, hi = felt & ((1 << 128) - 1), felt >> 128
        if j == 28:
            if hi != 0:
                return None
            halves = [(lo, 8)]
        else:
            halves = [(lo, 9), (hi, 9)]
        for value, count in halves:
            for _ in range(count):
                value, digit = divmod(value, Q)
                values.append(digit)
            if value != 0:
                return None
    return values


def salt_bytes(salt_a: int, salt_b: int) -> bytes:
    return salt_a.to_bytes(20, "little") + salt_b.to_bytes(20, "little")


def hash_to_point(message: int, salt: bytes) -> tuple[list[int], int]:
    """The SHAKE-256 hash-to-point, and how many 136-byte blocks it squeezed."""
    shake = hashlib.shake_256(salt + message.to_bytes(32, "little"))
    stream = shake.digest(WORDS_PER_BLOCK * 2 * 12)
    point: list[int] = []
    used = 0
    while len(point) < N:
        if 2 * used + 2 > len(stream):
            stream = shake.digest(len(stream) * 2)
        word = (stream[2 * used] << 8) | stream[2 * used + 1]
        used += 1
        if word < ACCEPT_BELOW:
            point.append(word % Q)
    return point, -(-used // WORDS_PER_BLOCK)


def centered(x: int) -> int:
    return x if x <= (Q - 1) // 2 else x - Q


@dataclass(frozen=True)
class Verdict:
    valid: bool
    reason: str
    blocks: int = 0
    norm: int = 0


def verify(message: int, public_key: list[int], signature: list[int]) -> Verdict:
    """What `Falcon512ShakeVerifier::verify` must answer for these felts."""
    if not 0 <= message < FELT_PRIME:
        return Verdict(False, "MESSAGE_RANGE")
    if len(public_key) != PUBKEY_FELTS or len(signature) != SIG_FELTS:
        return Verdict(False, "LENGTH")
    h_ntt = unpack_512(public_key)
    s1 = unpack_512(signature[0:29])
    hint = unpack_512(signature[31:60])
    if h_ntt is None or s1 is None or hint is None:
        return Verdict(False, "ENCODING")
    salt_a, salt_b = signature[29], signature[30]
    if not (0 <= salt_a < SALT_HALF_LIMIT and 0 <= salt_b < SALT_HALF_LIMIT):
        return Verdict(False, "SALT_RANGE")
    point, blocks = hash_to_point(message, salt_bytes(salt_a, salt_b))
    s1_ntt, hint_ntt = ntt(s1), ntt(hint)
    if any(s1_ntt[i] * h_ntt[i] % Q != hint_ntt[i] for i in range(N)):
        return Verdict(False, "HINT", blocks)
    norm = sum(centered((point[i] - hint[i]) % Q) ** 2 + centered(s1[i]) ** 2 for i in range(N))
    if norm > SIG_BOUND:
        return Verdict(False, "NORM", blocks, norm)
    return Verdict(True, "VALID", blocks, norm)

"""Falcon-1024 in this season's packed felt layout, in plain Python.

This is the reference the evaluator judges against: the packed public key and signature layout
of `Falcon1024Verifier` (the Falcon-512 season's hint layout, at n = 1024), the standard SHAKE-256
hash-to-point of the Falcon specification, and the verification equation with its norm bound.

Layout (OpenZeppelin's Falcon-512 layout, scaled):
- public key: 57 felts, the NTT-domain key h_ntt packed base q, nine coefficients per 128-bit
  half, the last felt holding sixteen (nine low, seven high);
- signature: packed s1 (57 felts) || salt as two 20-byte little-endian halves || packed
  mul_hint = s1 * h (57 felts);
- message: one felt, absorbed as its 32 little-endian bytes after the 40-byte salt.

The NTT follows falcon.py's (github.com/tprest/falcon.py, MIT) evaluation order. Every root list
it uses follows from the even entries of its n = 1024 list: odd entries are their negations, and
the list for n / 2 holds the squares of the even entries for n.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass

Q = 12289
N = 1024
SIG_BOUND = 70_265_242
PUBKEY_FELTS = 57
SIG_FELTS = 116
SALT_BYTES = 40
SALT_HALF_LIMIT = 1 << 160
FELT_PRIME = 2**251 + 17 * 2**192 + 1
WORDS_PER_BLOCK = 68  # one SHAKE-256 rate block of 136 bytes, read as 16-bit words
ACCEPT_BELOW = 5 * Q
FULL_SLOTS = 56  # 56 slots of 18 coefficients, then one of 16

# falcon.py's roots_dict_Zq[1024][0::2] (ntt_constants.phi2048_roots_Zq); see the docstring.
_ROOTS_1024_EVEN = (
    1826, 2926, 3171, 4489, 3238, 3708, 1136, 3449, 1092, 5209, 3359, 3205, 1928, 464, 4265, 3678,
    3163, 4032, 4840, 6127, 2068, 1389, 4404, 346, 1526, 4222, 125, 540, 3368, 4227, 612, 4238,
    1866, 5211, 4727, 1208, 3448, 343, 1908, 4538, 416, 814, 2450, 1705, 2164, 5416, 2110, 716,
    2429, 4103, 1721, 1536, 1373, 2982, 3589, 717, 3278, 5993, 5412, 4209, 3515, 438, 5061, 1218,
    2275, 2461, 5653, 4267, 3765, 1518, 4176, 5063, 3534, 3961, 4145, 1756, 5826, 2065, 4564, 3495,
    3114, 2769, 5966, 212, 5596, 5987, 579, 3889, 1131, 1445, 4860, 1125, 5734, 1176, 1275, 5508,
    5102, 412, 5845, 5588, 4963, 3744, 2528, 3056, 4505, 2257, 1417, 5676, 3087, 5835, 4883, 3975,
    4781, 4924, 448, 1014, 3942, 5232, 1327, 3607, 5836, 4566, 68, 2260, 3200, 1535, 60, 2717, 3343,
    4119, 2151, 1522, 20, 5002, 5163, 4608, 3654, 2894, 1314, 1744, 2455, 5690, 338, 3947, 4939,
    5115, 2442, 1248, 3959, 5797, 2148, 5959, 1892, 3624, 5598, 3344, 1029, 1945, 5724, 1325, 923,
    1038, 6085, 4167, 2231, 6092, 193, 2800, 1836, 425, 2185, 392, 375, 1620, 4578, 377, 2776, 1178,
    3511, 5478, 3408, 1942, 1165, 2575, 1255, 506, 5784, 1392, 3276, 3338, 2212, 2674, 1236, 3017,
    5246, 4475, 4705, 3121, 2600, 1057, 1226, 5518, 4739, 4251, 3028, 5216, 2360, 364, 2054, 2483,
    3042, 1344, 463, 3407, 1468, 3981, 204, 5509, 5219, 1409, 2689, 4605, 4138, 180, 4499, 5672,
    622, 1737, 5609, 636, 3982, 2947, 4335, 3393, 2291, 3375, 4235, 3825, 4913, 3528, 2900, 239,
    994, 4554, 512, 4670, 5464, 4906, 406, 1687, 5268, 146, 5189, 6094, 1403, 1804, 1842, 3840, 72,
    4113, 4352, 2828, 2712, 4834, 2643, 1095, 3045, 5781, 1241, 4378, 3451, 4094, 3020, 5673, 5406,
    4665, 4770, 944, 3669, 5287, 1251, 5410, 5275, 1790, 1040, 2035, 1882, 6125, 3815, 1734, 1350,
    5832, 3869, 4423, 1530, 1694, 2209, 1763, 3116, 189, 1279, 865, 5170, 2672, 2730, 5411, 2253,
    1868, 4518, 3094, 1160, 4820, 4974, 4565, 5078, 1783, 2840, 2478, 4194, 3019, 5118, 502, 1901,
    2602, 6063, 3793, 1573, 3846, 1030, 466, 3821, 1681, 5969, 4649, 2929, 6026, 2434, 791, 2827,
    2873, 1120, 2535, 21, 5808, 170, 5650, 874, 2301, 648, 150, 2307, 4289, 3317, 2532, 3332, 139,
    2940, 2046, 1481, 2957, 1701, 3466, 4697, 3578, 2626, 530, 778, 4504, 4390, 4218, 3758, 3454,
    982, 2276, 2593, 879, 8, 457, 4301, 4523, 1849, 5776, 3268, 3795, 4719, 751, 910, 5900, 3065,
    1506, 4483, 5703, 5043, 826, 1398, 3090, 5789, 3502, 5618, 1658, 4684, 3360, 63, 5135, 2373,
    4987, 3670, 3808, 578, 5368, 450, 1944, 2622, 5386, 510, 4661, 1280, 614, 24, 1371, 5039, 5547,
    904, 2485, 1927, 1015, 881, 365, 4510, 2637, 2946, 5461, 2334, 1223, 4411, 1590, 1802, 1555,
    5103, 1891, 3469, 6138, 4443, 3418, 417, 2293, 4693, 2338, 3572, 1282, 2021, 2832, 3929, 1706,
    3229, 4730, 3120, 6105, 6086, 5646, 3753, 3941, 3536, 5370, 7, 1936, 845, 3723, 3154, 5054,
    3285, 4360, 769, 5526, 50, 216, 4153, 2213, 3805, 767, 2633, 1406, 5349, 2945, 3232, 293, 4855,
    3769, 4099, 3944, 5530, 5604, 3480, 2171, 1265, 3007, 5207, 4050, 5202, 844, 4590, 5082, 980,
    682, 567, 2941, 5289, 5662, 3221, 4273, 3837, 2595,
)


def _root_lists() -> dict[int, list[int]]:
    lists: dict[int, list[int]] = {}
    evens = list(_ROOTS_1024_EVEN)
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


def _half(chunk: list[int]) -> int:
    acc = 0
    for c in reversed(chunk):
        acc = acc * Q + c
    return acc


def pack_1024(values: list[int]) -> list[int]:
    """Base-q packing, as packing.cairo reads it: felt = pack9(lo) + 2^128 * pack9(hi)."""
    if len(values) != N or not all(0 <= v < Q for v in values):
        raise ValueError("pack_1024 needs 1024 coefficients in [0, q)")
    felts = [_half(values[18 * j:18 * j + 9]) + (_half(values[18 * j + 9:18 * j + 18]) << 128)
             for j in range(FULL_SLOTS)]
    felts.append(_half(values[1008:1017]) + (_half(values[1017:1024]) << 128))
    return felts


def unpack_1024(felts: list[int]) -> list[int] | None:
    """The inverse of `pack_1024`, or None for any non-canonical or out-of-range encoding."""
    if len(felts) != PUBKEY_FELTS:
        return None
    values: list[int] = []
    for j, felt in enumerate(felts):
        if not 0 <= felt < FELT_PRIME:
            return None
        lo, hi = felt & ((1 << 128) - 1), felt >> 128
        halves = [(lo, 9), (hi, 7)] if j == FULL_SLOTS else [(lo, 9), (hi, 9)]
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
    stream = shake.digest(WORDS_PER_BLOCK * 2 * 24)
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
    """What `Falcon1024Verifier::verify` must answer for these felts."""
    if not 0 <= message < FELT_PRIME:
        return Verdict(False, "MESSAGE_RANGE")
    if len(public_key) != PUBKEY_FELTS or len(signature) != SIG_FELTS:
        return Verdict(False, "LENGTH")
    h_ntt = unpack_1024(public_key)
    s1 = unpack_1024(signature[0:57])
    hint = unpack_1024(signature[59:116])
    if h_ntt is None or s1 is None or hint is None:
        return Verdict(False, "ENCODING")
    salt_a, salt_b = signature[57], signature[58]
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

"""ML-DSA-44 verification (NIST FIPS 204), the reference the ML-DSA evaluator judges against.

Written from FIPS 204 alone, algorithm by algorithm (numbers in the comments), verify-only: no
secret key and no signing. It agrees with every ML-DSA-44 case of NIST's ACVP sigVer vectors
(tests/data). `verify` is ML-DSA.Verify (Algorithm 3, the pure variant) over bytes; `verify_felts`
is the same check over the Starknet encoding the challenge's Cairo verifier takes:

- the message is the transaction hash, a felt, as 32 big-endian bytes, signed with the empty
  context string, so M' = 0x00 || 0x00 || M;
- the public key (1,312 bytes) and the signature (2,420 bytes) are packed 31 bytes per felt,
  little-endian within each felt, the last felt holding the remainder: 43 and 79 felts. A felt
  with any bit set above its bytes is malformed, so every key and signature has one encoding.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass

Q = 8380417
N = 256
D = 13
TAU = 39
LAMBDA = 128
GAMMA1 = 1 << 17
GAMMA2 = (Q - 1) // 88
K, L = 4, 4
ETA = 2
BETA = TAU * ETA
OMEGA = 80
ZETA = 1753  # a primitive 512th root of unity mod Q

PK_BYTES = 32 + 32 * K * 10            # 1,312: rho and t1 at 10 bits a coefficient
C_TILDE_BYTES = LAMBDA // 4            # 32
Z_BITS = 18                            # bitlen(GAMMA1 - 1) + 1
SIG_BYTES = C_TILDE_BYTES + 32 * L * Z_BITS + OMEGA + K   # 2,420
FELT_BYTES = 31
PK_FELTS = -(-PK_BYTES // FELT_BYTES)  # 43
SIG_FELTS = -(-SIG_BYTES // FELT_BYTES)  # 79
FELT_PRIME = 2**251 + 17 * 2**192 + 1


def _bitrev8(x: int) -> int:
    return int(f"{x:08b}"[::-1], 2)


ZETAS = [pow(ZETA, _bitrev8(k), Q) for k in range(N)]  # zetas[k] = zeta^BitRev8(k) mod q


def ntt(w: list[int]) -> list[int]:
    """Algorithm 41."""
    a = list(w)
    m, length = 0, 128
    while length >= 1:
        start = 0
        while start < N:
            m += 1
            z = ZETAS[m]
            for j in range(start, start + length):
                t = z * a[j + length] % Q
                a[j + length] = (a[j] - t) % Q
                a[j] = (a[j] + t) % Q
            start += 2 * length
        length //= 2
    return a


def intt(w_hat: list[int]) -> list[int]:
    """Algorithm 42."""
    a = list(w_hat)
    m, length = N, 1
    while length < N:
        start = 0
        while start < N:
            m -= 1
            z = Q - ZETAS[m]
            for j in range(start, start + length):
                t = a[j]
                a[j] = (t + a[j + length]) % Q
                a[j + length] = z * (t - a[j + length]) % Q
            start += 2 * length
        length *= 2
    f = 8347681  # 256^-1 mod q
    return [f * x % Q for x in a]


def _bits(data: bytes) -> list[int]:
    """BytesToBits (Algorithm 12): little-endian bits of each byte."""
    return [(byte >> i) & 1 for byte in data for i in range(8)]


def simple_bit_unpack(data: bytes, bits: int) -> list[int]:
    """SimpleBitUnpack (Algorithm 18) for coefficients of `bits` bits."""
    stream = _bits(data)
    return [sum(stream[i * bits + j] << j for j in range(bits)) for i in range(N)]


def bit_unpack(data: bytes, a: int, b: int) -> list[int]:
    """BitUnpack (Algorithm 19): coefficients in [-a, b], stored as b - x."""
    bits = (a + b).bit_length()
    return [b - x for x in simple_bit_unpack(data, bits)]


def hint_bit_unpack(y: bytes) -> list[list[int]] | None:
    """HintBitUnpack (Algorithm 21); None for a malformed hint."""
    h = [[0] * N for _ in range(K)]
    index = 0
    for i in range(K):
        if y[OMEGA + i] < index or y[OMEGA + i] > OMEGA:
            return None
        first = index
        while index < y[OMEGA + i]:
            if index > first and y[index - 1] >= y[index]:
                return None
            h[i][y[index]] = 1
            index += 1
    for i in range(index, OMEGA):
        if y[i] != 0:
            return None
    return h


def pk_decode(pk: bytes) -> tuple[bytes, list[list[int]]]:
    """Algorithm 23."""
    rho = pk[:32]
    t1 = [simple_bit_unpack(pk[32 + 320 * i: 32 + 320 * (i + 1)], 10) for i in range(K)]
    return rho, t1


def sig_decode(sig: bytes) -> tuple[bytes, list[list[int]], list[list[int]] | None]:
    """Algorithm 27."""
    c_tilde = sig[:C_TILDE_BYTES]
    width = 32 * Z_BITS
    z = [bit_unpack(sig[C_TILDE_BYTES + width * i: C_TILDE_BYTES + width * (i + 1)], GAMMA1 - 1, GAMMA1)
         for i in range(L)]
    h = hint_bit_unpack(sig[C_TILDE_BYTES + width * L:])
    return c_tilde, z, h


def rej_ntt_poly(seed: bytes) -> list[int]:
    """RejNTTPoly (Algorithm 30) with CoeffFromThreeBytes (Algorithm 14), over SHAKE-128."""
    stream = hashlib.shake_128(seed).digest(168 * 8)  # far more than any seed needs
    a, pos = [], 0
    while len(a) < N:
        b0, b1, b2 = stream[pos], stream[pos + 1], stream[pos + 2] & 0x7F
        pos += 3
        coeff = (b2 << 16) | (b1 << 8) | b0
        if coeff < Q:
            a.append(coeff)
    return a


def expand_a(rho: bytes) -> list[list[list[int]]]:
    """Algorithm 32: A_hat[r][s] from rho || s || r."""
    return [[rej_ntt_poly(rho + bytes([s, r])) for s in range(L)] for r in range(K)]


def sample_in_ball(rho: bytes) -> list[int]:
    """Algorithm 29, over SHAKE-256: tau coefficients of +-1."""
    stream = hashlib.shake_256(rho).digest(136 * 4)
    signs = int.from_bytes(stream[:8], "little")
    c, pos = [0] * N, 8
    for i in range(N - TAU, N):
        while True:
            j = stream[pos]
            pos += 1
            if j <= i:
                break
        c[i] = c[j]
        c[j] = 1 - 2 * (signs & 1)
        signs >>= 1
    return c


def decompose(r: int) -> tuple[int, int]:
    """Algorithm 36."""
    r_plus = r % Q
    r0 = r_plus % (2 * GAMMA2)
    if r0 > GAMMA2:
        r0 -= 2 * GAMMA2
    if r_plus - r0 == Q - 1:
        return 0, r0 - 1
    return (r_plus - r0) // (2 * GAMMA2), r0


def use_hint(h: int, r: int) -> int:
    """Algorithm 40."""
    m = (Q - 1) // (2 * GAMMA2)
    r1, r0 = decompose(r)
    if h == 1 and r0 > 0:
        return (r1 + 1) % m
    if h == 1 and r0 <= 0:
        return (r1 - 1) % m
    return r1


def w1_encode(w1: list[list[int]]) -> bytes:
    """Algorithm 28: each coefficient in [0, 43] as 6 bits (SimpleBitPack)."""
    out = bytearray()
    for poly in w1:
        acc, nbits = 0, 0
        for coeff in poly:
            acc |= coeff << nbits
            nbits += 6
            while nbits >= 8:
                out.append(acc & 0xFF)
                acc >>= 8
                nbits -= 8
    return bytes(out)


def H(data: bytes, n: int) -> bytes:
    return hashlib.shake_256(data).digest(n)


def verify_internal(pk: bytes, message_prime: bytes, sig: bytes, norm_bound: int = GAMMA1 - BETA) -> bool:
    """ML-DSA.Verify_internal (Algorithm 8)."""
    return check_internal(pk, message_prime, sig, norm_bound) == "VALID"


def check_internal(pk: bytes, message_prime: bytes, sig: bytes, norm_bound: int = GAMMA1 - BETA) -> str:
    """Algorithm 8's verdict with the check that decided it."""
    if len(pk) != PK_BYTES:
        return "LENGTH"
    return check_mu(pk, H(H(pk, 64) + message_prime, 64), sig, norm_bound)


def verify_mu(pk: bytes, mu: bytes, sig: bytes, norm_bound: int = GAMMA1 - BETA) -> bool:
    """Algorithm 8 from mu = H(tr || M', 64) on: FIPS 204's external-mu form."""
    return check_mu(pk, mu, sig, norm_bound) == "VALID"


def check_mu(pk: bytes, mu: bytes, sig: bytes, norm_bound: int = GAMMA1 - BETA) -> str:
    """VALID, or the check a signature fails: LENGTH, HINT (HintBitUnpack refuses it), NORM
    (||z||inf >= norm_bound, GAMMA1 - BETA unless a test generator loosens it) or CHALLENGE
    (c_tilde differs from the recomputed one)."""
    if len(pk) != PK_BYTES or len(sig) != SIG_BYTES or len(mu) != 64:
        return "LENGTH"
    rho, t1 = pk_decode(pk)
    c_tilde, z, h = sig_decode(sig)
    if h is None:
        return "HINT"
    if max(abs(x) for poly in z for x in poly) >= norm_bound:
        return "NORM"
    a_hat = expand_a(rho)
    c_hat = ntt([x % Q for x in sample_in_ball(c_tilde)])
    z_hat = [ntt([x % Q for x in poly]) for poly in z]
    t1_hat = [ntt([(x << D) % Q for x in poly]) for poly in t1]
    w1 = []
    for i in range(K):
        acc = [0] * N
        for j in range(L):
            acc = [(x + y * w) % Q for x, y, w in zip(acc, a_hat[i][j], z_hat[j])]
        acc = [(x - c * t) % Q for x, c, t in zip(acc, c_hat, t1_hat[i])]
        w_approx = intt(acc)
        w1.append([use_hint(h[i][n], w_approx[n]) for n in range(N)])
    return "VALID" if H(mu + w1_encode(w1), C_TILDE_BYTES) == c_tilde else "CHALLENGE"


def verify(pk: bytes, message: bytes, sig: bytes, context: bytes = b"", norm_bound: int = GAMMA1 - BETA) -> bool:
    """ML-DSA.Verify (Algorithm 3), the pure variant."""
    if len(context) > 255:
        return False
    return verify_internal(pk, bytes([0, len(context)]) + context + message, sig, norm_bound)


def z_coefficients(sig: bytes) -> list[int]:
    """z's 1,024 coefficients, in [-(GAMMA1 - 1), GAMMA1], from a 2,420-byte signature."""
    return [x for poly in sig_decode(sig)[1] for x in poly]


def z_bytes(z: list[int]) -> bytes:
    """BitPack(z, GAMMA1 - 1, GAMMA1) (Algorithm 17) for 1,024 coefficients: the inverse of sigDecode's z."""
    acc = 0
    for index, value in enumerate(z):
        acc |= (GAMMA1 - value) << (Z_BITS * index)
    return acc.to_bytes(32 * L * Z_BITS, "little")


def hint_count(sig: bytes) -> int:
    """How many hints a signature carries: its last count byte."""
    return sig[-1]


def pack_felts(data: bytes) -> list[int]:
    """Bytes, 31 to a felt, little-endian within each felt; the last felt takes the rest."""
    return [int.from_bytes(data[i:i + FELT_BYTES], "little") for i in range(0, len(data), FELT_BYTES)]


def unpack_felts(felts: list[int], total: int) -> bytes | None:
    """The inverse of pack_felts, or None when a felt is out of range or has bits above its bytes."""
    if len(felts) != -(-total // FELT_BYTES):
        return None
    out = bytearray()
    for index, felt in enumerate(felts):
        size = min(FELT_BYTES, total - FELT_BYTES * index)
        if not isinstance(felt, int) or not 0 <= felt < 1 << (8 * size):
            return None
        out += felt.to_bytes(size, "little")
    return bytes(out)


def message_bytes(message_hash: int) -> bytes:
    """The signed message: the felt as 32 big-endian bytes."""
    return message_hash.to_bytes(32, "big")


@dataclass(frozen=True)
class Verdict:
    valid: bool
    reason: str


def verify_felts(message_hash: int, public_key: list[int], signature: list[int],
                 norm_bound: int = GAMMA1 - BETA) -> Verdict:
    """The challenge's check over felts: what the Cairo verifier must answer. The reason is VALID,
    MESSAGE_NOT_A_FELT, MALFORMED_ENCODING or the failing check of `check_mu`."""
    if not 0 <= message_hash < FELT_PRIME:
        return Verdict(False, "MESSAGE_NOT_A_FELT")
    pk = unpack_felts(public_key, PK_BYTES)
    sig = unpack_felts(signature, SIG_BYTES)
    if pk is None or sig is None:
        return Verdict(False, "MALFORMED_ENCODING")
    reason = check_internal(pk, bytes([0, 0]) + message_bytes(message_hash), sig, norm_bound)
    return Verdict(reason == "VALID", reason)

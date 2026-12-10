"""The baseline NTT's lazy felt252 schedule (baseline/crates/ml_dsa_44/src/ntt.cairo), mirrored with
exact integers: the offsets it uses, and a check on random and adversarial inputs that it equals FIPS
204's Algorithms 41 and 42 with every intermediate below 2^126, so felt252 never wraps and every
reduction input fits u128.

    python3 research/mldsa/scripts/lazy_ntt.py
"""
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "evaluator"))
from mldsa_eval import mldsa44 as M  # noqa: E402

Q, LIMIT = M.Q, 1 << 126
F = 8347681  # 256^-1 mod q


def ceil_q(x):
    return -(-x // Q) * Q


def forward_offsets():
    """Per layer within a 4-layer group: inputs < B, B starts at q (reduced), B *= q + 1;
    off = q * B covers every product z * b <= (q - 1)(B - 1)."""
    offs, b = [], Q
    for _ in range(4):
        offs.append(Q * b)
        b *= Q + 1
    return offs, b  # b bounds the group's outputs


def inverse_offsets():
    """Inputs < C (C starts at q); sums < 2C; differences t + off - u with off the least multiple
    of q >= C - 1; products z * diff with z < q."""
    offs, c = [], Q
    for _ in range(4):
        off = ceil_q(c - 1)
        offs.append(off)
        c = max(2 * (c - 1), (Q - 1) * ((c - 1) + off)) + 1
    return offs, c


FWD, FWD_BOUND = forward_offsets()
INV, INV_BOUND = inverse_offsets()
assert FWD_BOUND <= LIMIT and INV_BOUND <= LIMIT, (FWD_BOUND.bit_length(), INV_BOUND.bit_length())
ZETAS = M.ZETAS
F_ZETA1 = F * (Q - ZETAS[1]) % Q  # the last inverse layer's twiddle with 256^-1 folded in


def ntt_lazy(w):
    a, top, m = list(w), 0, 0
    for group in range(2):
        for k in range(4):
            length = 128 >> (4 * group + k)
            out = []
            for start in range(0, 256, 2 * length):
                m += 1
                z = ZETAS[m]
                low, high = a[start:start + length], a[start + length:start + 2 * length]
                out += [x + z * y for x, y in zip(low, high)]
                out += [x + FWD[k] - z * y for x, y in zip(low, high)]
            top = max(top, max(out))
            assert min(out) >= 0
            a = out
        a = [x % Q for x in a]
    return a, top


def intt_lazy(w):
    a, top, m = list(w), 0, 256
    for group in range(2):
        for k in range(4):
            length = 1 << (4 * group + k)
            last = group == 1 and k == 3
            out = []
            for start in range(0, 256, 2 * length):
                m -= 1
                z = F_ZETA1 if last else Q - ZETAS[m]
                low, high = a[start:start + length], a[start + length:start + 2 * length]
                out += [(F * (x + y) if last else x + y) for x, y in zip(low, high)]
                out += [z * (x + INV[k] - y) for x, y in zip(low, high)]
            top = max(top, max(out))
            assert min(out) >= 0
            a = out
        a = [x % Q for x in a]
    return a, top


if __name__ == "__main__":
    rng = random.Random(1)
    inputs = [[Q - 1] * 256, [0] * 256, [Q - 1, 0] * 128, list(range(256))]
    inputs += [[rng.randrange(Q) for _ in range(256)] for _ in range(300)]
    worst_f = worst_i = 0
    for w in inputs:
        got, top = ntt_lazy(w)
        assert got == M.ntt(w)
        worst_f = max(worst_f, top)
        got, top = intt_lazy(w)
        assert got == M.intt(w)
        worst_i = max(worst_i, top)
    print("forward offsets", FWD, "bound bits", FWD_BOUND.bit_length(), "seen", worst_f.bit_length())
    print("inverse offsets", INV, "bound bits", INV_BOUND.bit_length(), "seen", worst_i.bit_length())
    print("F_ZETA1", F_ZETA1, "; lazy NTT and INTT equal FIPS 204 on", len(inputs), "inputs")

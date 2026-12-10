"""The BLAKE2s baseline: the compression function in place on a working state (ten rounds of G,
each add a 32-bit ripple-carry adder, rotations free as relabelings), the digest copied out, the
working state uncomputed by running the rounds backwards: 960 adders, 59,520 Toffolis, 1,284 qubits,
Toffoli depth 14,880."""
from __future__ import annotations

from ..arith import Arith
from ..circuit import Circuit

IV = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]
SIGMA = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15], [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4], [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13], [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11], [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5], [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
]
MIXES = [(0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15), (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14)]


def rotr(word: list[int], k: int) -> list[int]:
    """The word rotated right by k bits: bit i of the result is bit (i + k) of the word."""
    return word[k:] + word[:k]


def build_blake2s() -> Circuit:
    c = Circuit()
    m = [c.alloc(32) for _ in range(16)]
    d = [c.alloc(32) for _ in range(8)]
    c.register([q for w in m for q in w])
    c.register([q for w in d for q in w])
    v = [c.alloc(32) for _ in range(16)]
    cin = c.alloc(4)  # one carry ancilla per G of a half-round, so the four run side by side
    arith = Arith(c, 32)
    add = arith.add_mod2n()
    sub = c.inverse(add)
    h0 = [IV[0] ^ 0x01010020] + IV[1:]
    init = h0 + [IV[0], IV[1], IV[2], IV[3], IV[4] ^ 64, IV[5], IV[6] ^ 0xffffffff, IV[7]]
    for word, value in zip(v, init):
        c.xs(word, value)

    def plan(a: int, b: int, cc: int, dd: int, x: list[int], y: list[int]) -> list[tuple]:
        # Addends are named, not captured: a word's qubits change as it is rotated.
        return [("add", a, ("v", b)), ("add", a, ("m", x)), ("xor", dd, a), ("rot", dd, 16), ("add", cc, ("v", dd)),
                ("xor", b, cc), ("rot", b, 12), ("add", a, ("v", b)), ("add", a, ("m", y)), ("xor", dd, a), ("rot", dd, 8),
                ("add", cc, ("v", dd)), ("xor", b, cc), ("rot", b, 7)]

    def apply(step: tuple, lane: int, forward: bool) -> None:
        kind, target = step[0], step[1]
        if kind == "add":
            source, which = step[2]
            addend = v[which] if source == "v" else which
            c.call(add if forward else sub, *addend, *v[target], cin[lane])
        elif kind == "xor":
            for s, t in zip(v[step[2]], v[target]):
                c.cx(s, t)
        elif kind == "rot":
            v[target] = rotr(v[target], step[2] if forward else 32 - step[2])

    def rounds(forward: bool) -> None:
        for r in (range(10) if forward else reversed(range(10))):
            s = SIGMA[r]
            mixes = list(enumerate(MIXES))
            for j, (a, b, cc, dd) in (mixes if forward else reversed(mixes)):
                steps = plan(a, b, cc, dd, m[s[2 * j]], m[s[2 * j + 1]])
                for step in (steps if forward else reversed(steps)):
                    apply(step, j % 4, forward)

    rounds(True)
    for i in range(8):
        c.xs(d[i], h0[i])
        for s, t in zip(v[i], d[i]):
            c.cx(s, t)
        for s, t in zip(v[i + 8], d[i]):
            c.cx(s, t)
    rounds(False)
    for word, value in zip(v, init):
        c.xs(word, value)
    return c

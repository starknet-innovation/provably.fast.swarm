"""The Poseidon2-M31 baseline: every round out of place (its x^5 by three schoolbook
multiplications, its linear layer by modular additions of rotated views, since 2x mod 2^31 - 1
is a rotation), all intermediate states kept, the result copied out, everything uncomputed in
reverse. Deliberately plain: 16,900 qubits and 27.2 million Toffolis, so that an in-place
linear layer, a cheaper 31-bit multiplier or a pebbled schedule each show at once."""
from __future__ import annotations

from ..arith import Arith, controlled_copy
from ..circuit import Circuit

P = (1 << 31) - 1
N = 31
RC_EXTERNAL_INITIAL = [
    [0x768bab52, 0x70e0ab7d, 0x3d266c8a, 0x6da42045, 0x600fef22, 0x41dace6b, 0x64f9bdd4, 0x5d42d4fe, 0x76b1516d, 0x6fc9a717, 0x70ac4fb6, 0x00194ef6, 0x22b644e2, 0x1f7916d5, 0x47581be2, 0x2710a123],
    [0x6284e867, 0x018d3afe, 0x5df99ef3, 0x4c1e467b, 0x566f6abc, 0x2994e427, 0x538a6d42, 0x5d7bf2cf, 0x7fda2dab, 0x0fd854c4, 0x46922fca, 0x3d7763a1, 0x19fd05ca, 0x0a4bbb43, 0x15075851, 0x3d903d76],
    [0x2d290ff7, 0x40809fa0, 0x59dac6ec, 0x127927a2, 0x6bbf0ea0, 0x0294140f, 0x24742976, 0x6e84c081, 0x22484f4a, 0x354cae59, 0x0453ffe1, 0x3f47a3cc, 0x0088204e, 0x6066e109, 0x3b7c4b80, 0x6b55665d],
    [0x3bc4b897, 0x735bf378, 0x508daf42, 0x1884fc2b, 0x7214f24c, 0x7498be0a, 0x1a60e640, 0x3303f928, 0x29b46376, 0x5c96bb68, 0x65d097a5, 0x1d358e9f, 0x4a9a9017, 0x4724cf76, 0x347af70f, 0x1e77e59a],
]
RC_EXTERNAL_FINAL = [
    [0x57090613, 0x1fa42108, 0x17bbef50, 0x1ff7e11c, 0x047b24ca, 0x4e140275, 0x4fa086f5, 0x079b309c, 0x1159bd47, 0x6d37e4e5, 0x075d8dce, 0x12121ca0, 0x7f6a7c40, 0x68e182ba, 0x5493201b, 0x0444a80e],
    [0x0064f4c6, 0x6467abe6, 0x66975762, 0x2af68f9b, 0x345b33be, 0x1b70d47f, 0x053db717, 0x381189cb, 0x43b915f8, 0x20df3694, 0x0f459d26, 0x77a0e97b, 0x2f73e739, 0x1876c2f9, 0x65a0e29a, 0x4cabefbe],
    [0x5abd1268, 0x4d34a760, 0x12771799, 0x69a0c9ac, 0x39091e55, 0x7f611cd0, 0x3af055da, 0x7ac0bbdf, 0x6e0f3a24, 0x41e3b6f7, 0x49b3756d, 0x568bc538, 0x20c079d8, 0x1701c72c, 0x7670dc6c, 0x5a439035],
    [0x7c93e00e, 0x561fbb4d, 0x1178907b, 0x02737406, 0x32fb24f1, 0x6323b60a, 0x6ab12418, 0x42c99cea, 0x155a0b97, 0x53d1c6aa, 0x2bd20347, 0x279b3d73, 0x4f5f3c70, 0x0245af6c, 0x238359d3, 0x49966a59],
]
RC_INTERNAL = [0x7f7ec4bf, 0x0421926f, 0x5198e669, 0x34db3148, 0x4368bafd, 0x66685c7f, 0x78d3249a, 0x60187881,
               0x76dad67a, 0x0690b437, 0x1ea95311, 0x40e5369a, 0x38f103fc, 0x1d226a21]
M4 = [[2, 3, 1, 1], [1, 2, 3, 1], [1, 1, 2, 3], [3, 1, 1, 2]]
M_EXTERNAL = [[(2 if i // 4 == j // 4 else 1) * M4[i % 4][j % 4] for j in range(16)] for i in range(16)]
# 1 + diag(-2, 1, 2, 4, ..., 2^16): every row is the sum of the state plus this much more of its own element.
INTERNAL_EXTRA = [None, 0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 13, 14, 15, 16]  # shift k: 2^k more; None: -2 more


def rot(reg: list[int], k: int) -> list[int]:
    """The register read as its value times 2^k mod 2^31 - 1: bit i moves to bit i + k."""
    k %= N
    return reg[N - k:] + reg[:N - k]


class Poseidon2Builder:
    def __init__(self) -> None:
        self.c = Circuit()
        c = self.c
        self.state = [c.alloc(N) for _ in range(16)]
        self.out = [c.alloc(N) for _ in range(16)]
        c.register([q for e in self.state for q in e])
        c.register([q for e in self.out for q in e])
        self.p = c.alloc(N)
        self.k = c.alloc(N)      # a round constant, loaded with X gates when added
        self.xc = c.alloc(N)
        self.cin, self.flag, self.top, self.zero, self.junk = c.alloc(5)
        self.arith = Arith(c, N)
        self.modadd = self.arith.modadd()
        self.moddouble = self.arith.moddouble()
        self.mul = self._mul("mul31", square=False)
        self.sqr = self._mul("sqr31", square=True)

    def _mul(self, name: str, square: bool) -> str:
        """mul31: params x, y, z, p, xc, cin, flag, top, zero, junk: z (|0>) = x y mod p.
        sqr31: the same without y (a CALL never repeats a qubit): z = x^2 mod p."""
        c = self.c
        with c.subroutine(name, (4 if square else 5) * N + 5) as prm:
            x = prm[:N]
            y = x if square else prm[N:2 * N]
            rest = prm[N:] if square else prm[2 * N:]
            z, p, xc, anc = rest[:N], rest[N:2 * N], rest[2 * N:3 * N], rest[3 * N:]
            for i in reversed(range(N)):
                if i != N - 1:
                    c.call(self.moddouble, *z, *p, *anc)
                controlled_copy(c, y[i], x, xc)
                c.call(self.modadd, *xc, *z, *p, *anc)
                controlled_copy(c, y[i], x, xc)
        return name

    def anc(self) -> list[int]:
        return [self.cin, self.flag, self.top, self.zero, self.junk]

    def add_into(self, src: list[int], dst: list[int]) -> None:
        self.c.call(self.modadd, *src, *dst, *self.p, *self.anc())

    def add_constant(self, value: int, dst: list[int]) -> None:
        self.c.xs(self.k, value)
        self.add_into(self.k, dst)
        self.c.xs(self.k, value)

    def multiply(self, x: list[int], y: list[int], z: list[int], inverse: bool = False) -> None:
        if x is y:
            name = self.c.inverse(self.sqr) if inverse else self.sqr
            self.c.call(name, *x, *z, *self.p, *self.xc, *self.anc())
            return
        name = self.c.inverse(self.mul) if inverse else self.mul
        self.c.call(name, *x, *y, *z, *self.p, *self.xc, *self.anc())

    def sbox(self, t: list[int]) -> list[int]:
        c = self.c
        x2, x4, u = c.alloc(N), c.alloc(N), c.alloc(N)
        self.multiply(t, t, x2)
        self.multiply(x2, x2, x4)
        self.multiply(x4, t, u)
        self.multiply(x2, x2, x4, inverse=True)
        self.multiply(t, t, x2, inverse=True)
        c.free(x4)
        c.free(x2)
        return u

    def external_layer(self, src: list[list[int]]) -> list[list[int]]:
        dst = [self.c.alloc(N) for _ in range(16)]
        for i in range(16):
            for j in range(16):
                coefficient = M_EXTERNAL[i][j]
                for k in range(3):
                    if (coefficient >> k) & 1:
                        self.add_into(rot(src[j], k), dst[i])
        return dst

    def internal_layer(self, src: list[list[int]]) -> list[list[int]]:
        c = self.c
        total = c.alloc(N)
        for e in src:
            self.add_into(e, total)
        dst = [c.alloc(N) for _ in range(16)]
        for i in range(16):
            for s, d in zip(total, dst[i]):
                c.cx(s, d)
            extra = INTERNAL_EXTRA[i]
            if extra is None:
                # minus two of it: twice the negation, p - x being the complement of x in 31 bits
                for q in src[0]:
                    c.x(q)
                self.add_into(rot(src[0], 1), dst[i])
                for q in src[0]:
                    c.x(q)
            else:
                self.add_into(rot(src[i], extra), dst[i])
        for e in src:
            c.call(c.inverse(self.modadd), *e, *total, *self.p, *self.anc())
        c.free(total)
        return dst

    def build(self) -> Circuit:
        c = self.c
        c.xs(self.p, P)
        start = c.mark()
        r = self.external_layer(self.state)
        for rc in RC_EXTERNAL_INITIAL:
            for i in range(16):
                self.add_constant(rc[i], r[i])
            r = self.external_layer([self.sbox(e) for e in r])
        for rc in RC_INTERNAL:
            self.add_constant(rc, r[0])
            r = self.internal_layer([self.sbox(r[0])] + r[1:])
        for rc in RC_EXTERNAL_FINAL:
            for i in range(16):
                self.add_constant(rc[i], r[i])
            r = self.external_layer([self.sbox(e) for e in r])
        end = c.mark()
        for e, o in zip(r, self.out):
            for s, d in zip(e, o):
                c.cx(s, d)
        c.uncompute(start, end)
        c.xs(self.p, P)
        return c


def build_poseidon2() -> Circuit:
    return Poseidon2Builder().build()

"""The modular inversion baseline: Kaliski's almost inverse made reversible (Roetteler, Naehrig,
Svore and Lauter, 2017), plain and large. 2n rounds, each deciding its branch from the state
before it into seven fresh qubits that stay until the whole computation is undone; then r reduced
below p and negated, 2n controlled modular halvings, the result copied out, and everything run
backwards. About 215 n^2 Toffolis and 29 n qubits (13.8 million and 7,410 for BN254):
the branch bits, the halvings and the comparator are each a known target.

Round, on (u, v, r, s) with u = p, v = x, r = 0, s = 1 and a counter k, while v != 0:
  u even:       u = u / 2,  s = 2s
  v even:       v = v / 2,  r = 2r
  u > v:        u = (u - v) / 2,  r = r + s,  s = 2s
  otherwise:    v = (v - u) / 2,  s = r + s,  r = 2r
  k = k + 1
After 2n rounds v = 0, u = 1 and p - (r mod p) = x^-1 * 2^k mod p; then halve mod p k times.
"""
from __future__ import annotations

from ..arith import Arith
from ..circuit import Circuit


class Inverter:
    """The inversion on a circuit's own qubits. `forward(x)` leaves x^-1 mod p in `inverse` with x
    as it was and returns what `backward` needs to undo it; between the two the round flags stay."""

    def __init__(self, c: Circuit, modulus: int, n: int) -> None:
        w = n + 2  # u, v stay below p; r and s below 2p; every value fits with a zero on top
        u, v, r, s, p = (c.alloc(w) for _ in range(5))
        kbits = (2 * n).bit_length()
        k = c.alloc(kbits)
        cin, junk = c.alloc(2)
        ar, ark = Arith(c, w), Arith(c, kbits)
        sub, cadd, csub, less, kless = ar.sub(), ar.cadd(), ar.csub(), ar.less(), ark.less()

        with c.subroutine("rotdown", w + 1) as prm:
            # reg = reg / 2 under ctl, for an even reg: bit 0 (zero) goes to the top. Fredkins.
            ctl, reg = prm[0], prm[1:]
            for j in range(w - 1):
                c.ccx(ctl, reg[j + 1], reg[j])
                c.ccx(ctl, reg[j], reg[j + 1])
                c.ccx(ctl, reg[j + 1], reg[j])
        with c.subroutine("rotup", w + 1) as prm:
            # reg = 2 reg under ctl, for a reg with a zero top bit.
            ctl, reg = prm[0], prm[1:]
            for j in reversed(range(w - 1)):
                c.ccx(ctl, reg[j + 1], reg[j])
                c.ccx(ctl, reg[j], reg[j + 1])
                c.ccx(ctl, reg[j + 1], reg[j])

        def rotate_down(reg: list[int], ctl: int) -> None:
            c.call("rotdown", ctl, *reg)

        def rotate_up(reg: list[int], ctl: int) -> None:
            c.call("rotup", ctl, *reg)

        def any_set(reg: list[int], out: int, ladder: list[int]) -> None:
            """out ^= (some bit of reg is 1), through a ladder of ANDs of the complements, undone."""
            for q in reg:
                c.x(q)
            c.ccx(reg[0], reg[1], ladder[0])
            for j in range(2, len(reg)):
                c.ccx(ladder[j - 2], reg[j], ladder[j - 1])
            c.x(out)
            c.cx(ladder[-1], out)
            for j in reversed(range(2, len(reg))):
                c.ccx(ladder[j - 2], reg[j], ladder[j - 1])
            c.ccx(reg[0], reg[1], ladder[0])
            for q in reg:
                c.x(q)

        def increment(reg: list[int], ctl: int, ladder: list[int]) -> None:
            """reg += ctl: carries into a ladder, the flips, the ladder undone from the new value."""
            c.cx(ctl, ladder[0])
            for j in range(1, len(reg)):
                c.ccx(ladder[j - 1], reg[j - 1], ladder[j])
            for j in range(len(reg)):
                c.cx(ladder[j], reg[j])
            # Before the flips, reg[0..j) were all ones wherever ladder[j] is set; now they are all zeros.
            for q in reg[:-1]:
                c.x(q)
            for j in reversed(range(1, len(reg))):
                c.ccx(ladder[j - 1], reg[j - 1], ladder[j])
            for q in reg[:-1]:
                c.x(q)
            c.cx(ctl, ladder[0])

        # One round as a subroutine on its eight fresh flag qubits; u, v, r, s, p, k and the temporaries
        # are global, so a 2n-round circuit is 2n short lines.
        ladder_v = c.alloc(w - 1)
        ladder_k = c.alloc(kbits)
        g = c.alloc(1)[0]
        with c.subroutine("round", 8) as prm:
            live, a, t, b, tv, cc, d, _spare = prm
            any_set(v, live, ladder_v)
            c.x(u[0])
            c.ccx(live, u[0], a)            # a: live and u even
            c.x(u[0])
            c.ccx(live, u[0], t)            # t: live and u odd
            c.x(v[0])
            c.ccx(t, v[0], b)               # b: t and v even
            c.x(v[0])
            c.ccx(t, v[0], tv)              # tv: t and v odd
            c.call(less, *u, *v, cin, g)    # g ^= (v < u)
            c.ccx(tv, g, cc)                # cc: both odd and u > v
            c.x(g)
            c.ccx(tv, g, d)                 # d: both odd and u <= v
            c.x(g)
            c.call(less, *u, *v, cin, g)    # g back to zero before u and v change
            rotate_down(u, a)
            rotate_up(s, a)
            rotate_down(v, b)
            rotate_up(r, b)
            c.call(csub, cc, *v, *u, cin, junk)   # u -= v (no borrow: u > v)
            rotate_down(u, cc)
            c.call(cadd, cc, *s, *r, cin, junk)   # r += s (no carry: r + s < 2^w)
            rotate_up(s, cc)
            c.call(csub, d, *u, *v, cin, junk)
            rotate_down(v, d)
            c.call(cadd, d, *r, *s, cin, junk)
            rotate_up(r, d)
            increment(k, live, ladder_k)
        neg = c.alloc(w)
        iv = c.alloc(kbits)
        with c.subroutine("halve", 2) as prm:
            # neg = neg / 2 mod p under ctl = (i < k), i loaded in iv by the caller.
            ctl, odd = prm
            c.call(kless, *k, *iv, cin, ctl)   # ctl ^= (i < k)
            c.ccx(ctl, neg[0], odd)
            c.call(cadd, odd, *p, *neg, cin, junk)   # odd: neg += p, now even
            rotate_down(neg, ctl)

        self.c, self.modulus, self.n = c, modulus, n
        self.u, self.v, self.r, self.s, self.p, self.neg, self.iv = u, v, r, s, p, neg, iv
        self.cin, self.junk, self.sub, self.cadd = cin, junk, sub, cadd
        self.inverse = neg[:n]

    def forward(self, x: list[int]) -> tuple[int, int, list[int]]:
        c, n, modulus = self.c, self.n, self.modulus
        u, v, r, s, p, neg, iv, cin, junk = self.u, self.v, self.r, self.s, self.p, self.neg, self.iv, self.cin, self.junk
        held: list[int] = []

        def fresh(count: int) -> list[int]:
            qubits = c.alloc(count)
            held.extend(qubits)
            return qubits

        start = c.mark()
        c.xs(p, modulus)
        c.xs(u, modulus)
        for i in range(n):
            c.cx(x[i], v[i])
        c.x(s[0])
        for _ in range(2 * n):
            c.call("round", *fresh(8))
        # r below p: subtract p, add it back when that borrowed; the borrow bit stays.
        borrow = fresh(1)[0]
        c.call(self.sub, *p, *r, cin, borrow)
        c.call(self.cadd, borrow, *p, *r, cin, junk)
        c.cx(borrow, junk)                  # the add-back's carry out was the borrow itself
        c.xs(neg, modulus)
        c.call(self.sub, *r, *neg, cin, junk)    # neg = p - r, r <= p: no borrow
        for i in range(2 * n):
            c.xs(iv, i)
            c.call("halve", *fresh(2))
            c.xs(iv, i)
        return start, c.mark(), held

    def backward(self, span: tuple[int, int, list[int]]) -> None:
        start, end, held = span
        self.c.uncompute(start, end)
        self.c.free(held)


def build_modinv(modulus: int, n: int) -> Circuit:
    c = Circuit()
    x, z = c.alloc(n), c.alloc(n)
    c.register(x)
    c.register(z)
    inv = Inverter(c, modulus, n)
    span = inv.forward(x)
    for j in range(n):
        c.cx(inv.inverse[j], z[j])
    inv.backward(span)
    return c

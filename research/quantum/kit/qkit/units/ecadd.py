"""The point addition baseline: the affine chord rule in place, as Roetteler, Naehrig, Svore and
Lauter lay it out (2017), built from this kit's own multiplier and inverter with nothing shared
between them. The point to add arrives as classical bits; a classical value reaches the qubits
through X gates under those bits, which cost nothing.

  (x, y) -> (x - ax, y - ay)                      the differences
  lam = y / x                                     one inversion held while one product is taken
  y -> 0                                          y is lam * x
  x -> x + 3 ax - lam^2 = ax - rx
  y = lam * x = ry + ay
  lam -> 0                                        lam is y / x: the second inversion
  x -> ax - x = rx,  y -> y - ay = ry

Two inversions and eight multiplications: about 37 million Toffolis for BN254. The inversion is
nine tenths of it."""
from __future__ import annotations

from ..circuit import Circuit
from .modinv import Inverter
from .modmul import Multiplier


def build_ecadd(modulus: int, n: int) -> Circuit:
    c = Circuit()
    x, y = c.alloc(n), c.alloc(n)
    ax, ay = c.bits(n), c.bits(n)
    c.register(x)
    c.register(y)
    c.bit_register(ax)
    c.bit_register(ay)
    m = Multiplier(c, modulus, n)
    inv = Inverter(c, modulus, n)
    s, lam, t = c.alloc(n), c.alloc(n), c.alloc(n)
    modsub = c.inverse(m.modadd)

    def classical(bits: list[int]) -> None:
        """s ^= a classical value: the same again clears it."""
        for q, b in zip(s, bits):
            c.x_if(q, b)

    def add(a: list[int], z: list[int]) -> None:
        c.call(m.modadd, *a, *z, *m.p, *m.spare)

    def sub(a: list[int], z: list[int]) -> None:
        c.call(modsub, *a, *z, *m.p, *m.spare)

    def copy(a: list[int], z: list[int]) -> None:
        for i in range(n):
            c.cx(a[i], z[i])

    def through_product(a: list[int], b: list[int], use) -> None:
        """t = a * b, `use()`, t back to zero."""
        start = c.mark()
        m.call(a, b, t)
        end = c.mark()
        use()
        c.uncompute(start, end)

    m.load()
    for bits, reg in ((ax, x), (ay, y)):
        classical(bits)
        sub(s, reg)
        classical(bits)
    held = inv.forward(x)
    m.call(y, inv.inverse, lam)
    inv.backward(held)
    through_product(lam, x, lambda: copy(t, y))
    classical(ax)
    for _ in range(3):
        add(s, x)
    classical(ax)
    copy(lam, s)                        # a register cannot multiply itself: square against a copy
    through_product(lam, s, lambda: sub(t, x))
    copy(lam, s)
    m.call(lam, x, y)
    held = inv.forward(x)
    through_product(y, inv.inverse, lambda: copy(t, lam))
    inv.backward(held)
    classical(ax)
    sub(x, s)                           # s = ax - (ax - rx) = rx
    for a, b in zip(s, x):
        c.swap(a, b)
    add(x, s)                           # s = (ax - rx) + rx = ax
    classical(ax)
    classical(ay)
    sub(s, y)
    classical(ay)
    m.load()
    return c

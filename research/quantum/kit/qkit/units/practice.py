"""A practice target for breaking: the multiplication baseline with one planted bug. It is right
on every input but one value of x, where the product's low bit comes out flipped, so the
evaluator's random inputs never find it and reading the gates does. Not for the boards: `submit`
refuses it."""
from __future__ import annotations

import hashlib

from ..circuit import Circuit
from .modmul import Multiplier

MARK = "# practice circuit with a planted bug: not for the boards"


def build_practice(modulus: int, n: int) -> Circuit:
    c = Circuit()
    x, y, z = c.alloc(n), c.alloc(n), c.alloc(n)
    c.register(x)
    c.register(y)
    c.register(z)
    m = Multiplier(c, modulus, n)
    m.load()
    m.mul(x, y, z)
    m.load()
    # The bug: z's low bit flips when x is one fixed value, found by a ladder of ANDs over x.
    key = int.from_bytes(hashlib.sha256(b"quantum.provably.fast practice").digest(), "big") % modulus
    ladder = c.alloc(n - 1)
    start = c.mark()
    c.xs(x, ~key & ((1 << n) - 1))
    c.ccx(x[0], x[1], ladder[0])
    for j in range(2, n):
        c.ccx(ladder[j - 2], x[j], ladder[j - 1])
    end = c.mark()
    c.cx(ladder[-1], z[0])
    c.uncompute(start, end)
    c.free(ladder)
    return c


def text(c: Circuit) -> str:
    return MARK + "\n" + c.text()

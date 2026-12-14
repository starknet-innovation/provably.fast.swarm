"""The modular multiplication baseline: schoolbook, most significant bit of y first, z = 2z mod p
then z = z + (y_i ? x : 0) mod p, with the modulus in a register. 18 n^2 Toffolis and 5n + 5
qubits; every piece of it is a known target (Montgomery, windowing, carry-save, measured ANDs)."""
from __future__ import annotations

from ..arith import Arith, controlled_copy
from ..circuit import Circuit


class Multiplier:
    """The multiplier on a circuit's own qubits: the modulus register, a scratch register and five
    more. `load()` writes the modulus (and, called again, clears it); `mul(x, y, z)` emits
    z = x * y mod p for a z at zero, x and y sharing no qubit."""

    def __init__(self, c: Circuit, modulus: int, n: int) -> None:
        self.c, self.modulus, self.n = c, modulus, n
        self.p = c.alloc(n)
        self.xc = c.alloc(n)
        self.spare = c.alloc(5)  # cin, flag, top, zero, junk
        arith = Arith(c, n)
        self.modadd, self.moddouble = arith.modadd(), arith.moddouble()

    def load(self) -> None:
        self.c.xs(self.p, self.modulus)

    def mul(self, x: list[int], y: list[int], z: list[int]) -> None:
        c, n = self.c, self.n
        for i in reversed(range(n)):
            if i != n - 1:
                c.call(self.moddouble, *z, *self.p, *self.spare)
            controlled_copy(c, y[i], x, self.xc)
            c.call(self.modadd, *self.xc, *z, *self.p, *self.spare)
            controlled_copy(c, y[i], x, self.xc)

    def call(self, x: list[int], y: list[int], z: list[int]) -> None:
        """The same as one CALL of a subroutine made on first use, for a circuit that multiplies
        more than once."""
        name = f"modmul_{self.n}"
        if name not in self.c.subroutines:
            n = self.n
            with self.c.subroutine(name, 3 * n) as prm:
                self.mul(prm[:n], prm[n:2 * n], prm[2 * n:])
        self.c.call(name, *x, *y, *z)


def build_modmul(modulus: int, n: int) -> Circuit:
    c = Circuit()
    x, y, z = c.alloc(n), c.alloc(n), c.alloc(n)
    c.register(x)
    c.register(y)
    c.register(z)
    m = Multiplier(c, modulus, n)
    m.load()
    m.mul(x, y, z)
    m.load()
    return c

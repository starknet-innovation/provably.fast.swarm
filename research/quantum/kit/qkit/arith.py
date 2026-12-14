"""Reversible arithmetic on little-endian registers, as subroutines of a Circuit.

Adders are Cuccaro, Draper, Kutin and Moulton's ripple-carry adder (quant-ph/0410184): n MAJ
and n UMA steps, one Toffoli each, one borrowed |0> qubit for the carry in. The modular adder is
Vedral, Barenco and Ekert's (five adders) with the modulus held in a register of its own; the
modular doubling clears its flag by parity (2z is even, 2z - p is odd). Nothing here is clever:
these are the textbook circuits, written so the baselines are right, and every count in them is a
target.
"""
from __future__ import annotations

from .circuit import Circuit, Qubit


class Arith:
    """Subroutines for n-bit registers on one circuit, made on first use."""

    def __init__(self, c: Circuit, n: int) -> None:
        self.c, self.n = c, n

    # --- ripple-carry adder -----------------------------------------------------------------
    def _maj(self, a: Qubit, b: Qubit, cin: Qubit) -> None:
        # MAJ(c, b, a): b ^= a; c ^= a; a ^= b & c  (a becomes the carry out)
        self.c.cx(a, b)
        self.c.cx(a, cin)
        self.c.ccx(cin, b, a)

    def _maj_inv(self, a: Qubit, b: Qubit, cin: Qubit) -> None:
        self.c.ccx(cin, b, a)
        self.c.cx(a, cin)
        self.c.cx(a, b)

    def _uma(self, a: Qubit, b: Qubit, cin: Qubit) -> None:
        # UMA, the 2-CNOT-1-Toffoli form: a ^= b & c; c ^= a; b ^= c
        self.c.ccx(cin, b, a)
        self.c.cx(a, cin)
        self.c.cx(cin, b)

    def add(self) -> str:
        """add_n: params a[0..n), b[0..n), cin (|0>, borrowed), cout: b += a, cout ^= carry."""
        name = f"add_{self.n}"
        if name in self.c.subroutines:
            return name
        n = self.n
        with self.c.subroutine(name, 2 * n + 2) as p:
            a, b, cin, cout = p[:n], p[n:2 * n], p[2 * n], p[2 * n + 1]
            carries = [cin] + a[:-1]  # carry into bit i rides on a[i-1] after MAJ
            for i in range(n):
                self._maj(a[i], b[i], carries[i])
            self.c.cx(a[n - 1], cout)
            for i in reversed(range(n)):
                self._uma(a[i], b[i], carries[i])
        return name

    def add_mod2n(self) -> str:
        """addw_n: b += a mod 2^n, no carry out: params a, b, cin."""
        name = f"addw_{self.n}"
        if name in self.c.subroutines:
            return name
        n = self.n
        with self.c.subroutine(name, 2 * n + 1) as p:
            a, b, cin = p[:n], p[n:2 * n], p[2 * n]
            carries = [cin] + a[:-1]
            for i in range(n - 1):
                self._maj(a[i], b[i], carries[i])
            # the top bit needs only its sum: b[n-1] ^= a[n-1] ^ carry
            self.c.cx(a[n - 1], b[n - 1])
            self.c.cx(carries[n - 1], b[n - 1])
            for i in reversed(range(n - 1)):
                self._uma(a[i], b[i], carries[i])
        return name

    def cadd(self) -> str:
        """cadd_n: params ctl, a, b, cin, cout: if ctl: b += a, cout ^= carry. The carry chain
        runs either way (and is undone); only the sums and the carry out take the control."""
        name = f"cadd_{self.n}"
        if name in self.c.subroutines:
            return name
        n = self.n
        with self.c.subroutine(name, 2 * n + 3) as p:
            ctl, a, b, cin, cout = p[0], p[1:n + 1], p[n + 1:2 * n + 1], p[2 * n + 1], p[2 * n + 2]
            carries = [cin] + a[:-1]
            for i in range(n):
                self.c.ccx(ctl, a[i], b[i])
                self.c.cx(a[i], carries[i])
                self.c.ccx(carries[i], b[i], a[i])
            self.c.ccx(ctl, a[n - 1], cout)
            for i in reversed(range(n)):
                self.c.ccx(carries[i], b[i], a[i])
                self.c.cx(a[i], carries[i])
                self.c.ccx(ctl, carries[i], b[i])
        return name

    def sub(self) -> str:
        """sub_n: params a, b, cin, bout: b -= a, bout ^= borrow (1 when b < a)."""
        name = f"sub_{self.n}"
        if name in self.c.subroutines:
            return name
        n = self.n
        add = self.add()
        with self.c.subroutine(name, 2 * n + 2) as p:
            a, b, cin, bout = p[:n], p[n:2 * n], p[2 * n], p[2 * n + 1]
            # b - a = ~(~b + a); the carry out of ~b + a is 1 iff b < a
            for q in b:
                self.c.x(q)
            self.c.call(add, *a, *b, cin, bout)
            for q in b:
                self.c.x(q)
        return name

    def csub(self) -> str:
        """csub_n: params ctl, a, b, cin, bout: if ctl: b -= a, bout ^= borrow."""
        name = f"csub_{self.n}"
        if name in self.c.subroutines:
            return name
        n = self.n
        cadd = self.cadd()
        with self.c.subroutine(name, 2 * n + 3) as p:
            ctl, a, b, cin, bout = p[0], p[1:n + 1], p[n + 1:2 * n + 1], p[2 * n + 1], p[2 * n + 2]
            for q in b:
                self.c.cx(ctl, q)
            self.c.call(cadd, ctl, *a, *b, cin, bout)
            for q in b:
                self.c.cx(ctl, q)
        return name

    def less(self) -> str:
        """less_n: params a, b, cin, t: t ^= (b < a), a and b unchanged: the MAJ chain forward,
        copy the borrow, the chain back."""
        name = f"less_{self.n}"
        if name in self.c.subroutines:
            return name
        n = self.n
        with self.c.subroutine(name, 2 * n + 2) as p:
            a, b, cin, t = p[:n], p[n:2 * n], p[2 * n], p[2 * n + 1]
            carries = [cin] + a[:-1]
            for q in b:
                self.c.x(q)
            for i in range(n):
                self._maj(a[i], b[i], carries[i])
            self.c.cx(a[n - 1], t)
            for i in reversed(range(n)):
                self._maj_inv(a[i], b[i], carries[i])
            for q in b:
                self.c.x(q)
        return name

    # --- modular arithmetic, modulus in a register ---------------------------------------------
    def modadd(self) -> str:
        """modadd_n: params a, z, p, cin, flag, top, zero, junk: z = z + a mod p for a, z < p
        (Vedral, Barenco and Ekert). z has an extra top qubit and p a zero qubit above it, so the
        subtraction and the add-back run over n+1 bits; cin, flag, top, zero and junk are |0> in
        and out."""
        name = f"modadd_{self.n}"
        if name in self.c.subroutines:
            return name
        n = self.n
        wide = Arith(self.c, n + 1)
        add, less, sub, cadd = self.add(), self.less(), wide.sub(), wide.cadd()
        with self.c.subroutine(name, 3 * n + 5) as p:
            a, z, m = p[:n], p[n:2 * n], p[2 * n:3 * n]
            cin, flag, top, zero, junk = p[3 * n], p[3 * n + 1], p[3 * n + 2], p[3 * n + 3], p[3 * n + 4]
            self.c.call(add, *a, *z, cin, top)                  # z|top = z + a
            self.c.call(sub, *m, zero, *z, top, cin, flag)      # z|top -= p, flag = (z + a < p)
            self.c.call(cadd, flag, *m, zero, *z, top, cin, junk)  # if flag: z|top += p, carry into junk
            self.c.cx(flag, junk)                               # the carry out was flag itself
            self.c.call(less, *a, *z, cin, flag)                # flag ^= (z < a) = not flag
            self.c.x(flag)
        return name

    def moddouble(self) -> str:
        """moddouble_n: params z, p, cin, flag, top, zero, junk: z = 2z mod p for z < p. The
        doubling is a rotation of the n+1 qubits (SWAPs, free); the flag is cleared by parity."""
        name = f"moddouble_{self.n}"
        if name in self.c.subroutines:
            return name
        n = self.n
        wide = Arith(self.c, n + 1)
        sub, cadd = wide.sub(), wide.cadd()
        with self.c.subroutine(name, 2 * n + 5) as p:
            z, m = p[:n], p[n:2 * n]
            cin, flag, top, zero, junk = p[2 * n], p[2 * n + 1], p[2 * n + 2], p[2 * n + 3], p[2 * n + 4]
            whole = z + [top]
            for i in reversed(range(n)):                        # top <- z[n-1] <- ... <- z[0] <- 0
                self.c.swap(whole[i], whole[i + 1])
            self.c.call(sub, *m, zero, *z, top, cin, flag)
            self.c.call(cadd, flag, *m, zero, *z, top, cin, junk)
            self.c.cx(flag, junk)
            self.c.x(z[0])                                      # flag = 1 iff the result is even
            self.c.cx(z[0], flag)
            self.c.x(z[0])
        return name


def controlled_copy(c: Circuit, ctl: Qubit, src: list[Qubit], dst: list[Qubit]) -> None:
    """dst (|0>) ^= ctl ? src : 0, n Toffolis; the same again clears it. When the control is
    one of the source qubits, that bit is a plain copy."""
    for s, d in zip(src, dst):
        if s == ctl:
            c.cx(s, d)
        else:
            c.ccx(ctl, s, d)

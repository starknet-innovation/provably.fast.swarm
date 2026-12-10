"""A circuit builder that writes kickmix text with DEF/CALL subroutines.

Qubits are integers. `alloc(n)` hands out the lowest free ids (the evaluator counts qubits as the
highest id plus one, so reuse keeps the count down) and `free(qubits)` returns them, which is the
builder's promise that they are |0> again. A subroutine is built once with `subroutine(name, k)`
on parameter placeholders and called on any qubits; its inverse (gates in reverse order, every
gate here being its own inverse except a measured uncompute, which has none) is `inverse(name)`.
"""
from __future__ import annotations

import gzip
import heapq
from dataclasses import dataclass, field
from pathlib import Path


@dataclass(frozen=True)
class Param:
    """The i-th qubit parameter of a subroutine."""
    index: int

    def __str__(self) -> str:
        return f"${self.index}"


Qubit = int | Param


def _q(q: Qubit) -> str:
    return str(q) if isinstance(q, Param) else f"q{q}"


@dataclass
class Subroutine:
    name: str
    params: int
    lines: list[str] = field(default_factory=list)
    toffoli: int = 0


class Circuit:
    def __init__(self) -> None:
        self.lines: list[str] = []
        self.subroutines: dict[str, Subroutine] = {}
        self._current: Subroutine | None = None
        self._free: list[int] = []
        self._next = 0
        self._bits = 0
        self.registers: list[list[int]] = []
        self.toffoli = 0  # static, top level plus expanded calls

    # Qubits and bits
    def alloc(self, n: int = 1) -> list[int]:
        out = []
        for _ in range(n):
            if self._free:
                out.append(heapq.heappop(self._free))
            else:
                out.append(self._next)
                self._next += 1
        return out

    def free(self, qubits: list[int]) -> None:
        for q in qubits:
            heapq.heappush(self._free, q)

    @property
    def num_qubits(self) -> int:
        return self._next

    def bit(self) -> int:
        self._bits += 1
        return self._bits - 1

    def bits(self, n: int) -> list[int]:
        return [self.bit() for _ in range(n)]

    def register(self, qubits: list[int]) -> int:
        """Declares the next register of the unit, in the unit's order."""
        index = len(self.registers)
        self.registers.append(list(qubits))
        self._emit(f"REGISTER r{index}")
        for q in qubits:
            self._emit(f"APPEND_TO_REGISTER q{q} r{index}")
        return index

    def bit_register(self, bits: list[int]) -> int:
        """Declares the next register of the unit as classical bits (an input the evaluator
        writes before the first gate)."""
        index = len(self.registers)
        self.registers.append(list(bits))
        self._emit(f"REGISTER r{index}")
        for b in bits:
            self._emit(f"APPEND_TO_REGISTER b{b} r{index}")
        return index

    # Gates
    def _emit(self, line: str) -> None:
        if self._current is not None:
            self._current.lines.append(line)
        else:
            self.lines.append(line)

    def _count(self, n: int) -> None:
        if self._current is not None:
            self._current.toffoli += n
        else:
            self.toffoli += n

    def x(self, q: Qubit) -> None:
        self._emit(f"X {_q(q)}")

    def x_if(self, q: Qubit, bit: int) -> None:
        """X when a classical bit is 1: how a classical input reaches the qubits, at no cost."""
        self._emit(f"X {_q(q)} if b{bit}")

    def z(self, q: Qubit) -> None:
        self._emit(f"Z {_q(q)}")

    def cx(self, c: Qubit, t: Qubit) -> None:
        self._emit(f"CX {_q(c)} {_q(t)}")

    def cz(self, a: Qubit, b: Qubit) -> None:
        self._emit(f"CZ {_q(a)} {_q(b)}")

    def swap(self, a: Qubit, b: Qubit) -> None:
        self._emit(f"SWAP {_q(a)} {_q(b)}")

    def ccx(self, a: Qubit, b: Qubit, t: Qubit) -> None:
        self._emit(f"CCX {_q(a)} {_q(b)} {_q(t)}")
        self._count(1)

    def ccz(self, a: Qubit, b: Qubit, c: Qubit) -> None:
        self._emit(f"CCZ {_q(a)} {_q(b)} {_q(c)}")
        self._count(1)

    def and_(self, a: Qubit, b: Qubit, t: Qubit) -> None:
        """t (|0>) <- a AND b: one Toffoli."""
        self.ccx(a, b, t)

    def unand(self, a: Qubit, b: Qubit, t: Qubit) -> None:
        """Uncomputes t = a AND b by an X-basis measurement and a CZ fix (Gidney 2018): no
        Toffoli, one classical bit. t must hold a AND b, or the evaluator sees phase garbage.
        Inside a subroutine the bit is the body's own, so every call writes the same one: right,
        since each call reads it at once, but calls that share a bit cannot share a Toffoli layer."""
        b_ = self.bit()
        self._emit(f"HMR {_q(t)} b{b_}")
        self._emit(f"PUSH_CONDITION b{b_}")
        self._emit(f"CZ {_q(a)} {_q(b)}")
        self._emit("POP_CONDITION")

    def xs(self, qubits: list[Qubit], value: int) -> None:
        """X on the qubits where the little-endian constant has a 1."""
        for i, q in enumerate(qubits):
            if (value >> i) & 1:
                self.x(q)

    # Subroutines
    def subroutine(self, name: str, params: int) -> "_Builder":
        if name in self.subroutines:
            raise ValueError(f"subroutine {name} exists")
        return _Builder(self, name, params)

    def call(self, name: str, *qubits: Qubit) -> None:
        sub = self.subroutines[name]
        if len(qubits) != sub.params:
            raise ValueError(f"{name} takes {sub.params} qubits, got {len(qubits)}")
        if len({q for q in qubits}) != len(qubits):
            raise ValueError(f"{name} called with a repeated qubit")
        self._emit(f"CALL {name} " + " ".join(_q(q) for q in qubits))
        self._count(sub.toffoli)

    def inverse(self, name: str) -> str:
        """The subroutine's inverse: its lines reversed (CALLs become calls of inverses)."""
        inv = name[:-4] if name.endswith("_inv") and name[:-4] in self.subroutines else f"{name}_inv"
        if inv in self.subroutines:
            return inv
        sub = self.subroutines[name]
        lines = []
        for line in reversed(sub.lines):
            words = line.split()
            if words[0] == "CALL":
                lines.append(f"CALL {self.inverse(words[1])} " + " ".join(words[2:]))
            elif words[0] in ("HMR", "PUSH_CONDITION", "POP_CONDITION", "R"):
                raise ValueError(f"{name} measures: it has no inverse")
            else:
                lines.append(line)
        self.subroutines[inv] = Subroutine(inv, sub.params, lines, sub.toffoli)
        return inv

    def mark(self) -> int:
        """Where the top-level gate list stands, for `uncompute`."""
        if self._current is not None:
            raise ValueError("mark the top level, not a subroutine")
        return len(self.lines)

    def uncompute(self, since: int, until: int | None = None) -> None:
        """Undoes what was emitted at the top level between two marks: the same lines in reverse,
        each CALL replaced by the subroutine's inverse (every other gate is its own inverse)."""
        if self._current is not None:
            raise ValueError("uncompute at the top level")
        tail = self.lines[since:until]
        for line in reversed(tail):
            words = line.split()
            if words[0] == "CALL":
                self.call(self.inverse(words[1]), *[int(w[1:]) for w in words[2:]])
            elif words[0] in ("HMR", "PUSH_CONDITION", "POP_CONDITION", "R", "REGISTER", "APPEND_TO_REGISTER"):
                raise ValueError(f"cannot uncompute {words[0]}")
            else:
                if words[0] in ("CCX", "CCZ"):
                    self._count(1)
                self._emit(line)

    # Output
    def text(self) -> str:
        out = ["# quantum.provably.fast circuit (kickmix with DEF/CALL)"]
        for sub in self.subroutines.values():
            out.append(f"DEF {sub.name} {sub.params}")
            out.extend(sub.lines)
            out.append("END")
        out.extend(self.lines)
        return "\n".join(out) + "\n"

    def save(self, path: str | Path) -> Path:
        path = Path(path)
        data = self.text().encode()
        if path.suffix == ".gz":
            path.write_bytes(gzip.compress(data, mtime=0))
        else:
            path.write_bytes(data)
        return path


class _Builder:
    def __init__(self, circuit: Circuit, name: str, params: int) -> None:
        self.circuit, self.name, self.params = circuit, name, params

    def __enter__(self) -> list[Param]:
        if self.circuit._current is not None:
            raise ValueError("subroutines do not nest while being built; call the inner one")
        self.circuit._current = Subroutine(self.name, self.params)
        return [Param(i) for i in range(self.params)]

    def __exit__(self, kind, value, traceback) -> None:
        sub = self.circuit._current
        self.circuit._current = None
        if kind is None:
            self.circuit.subroutines[self.name] = sub

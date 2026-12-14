"""A plain-Python simulator with the evaluator's semantics (research/quantum/evaluator/src/sim.rs),
for the kit's own tests: shots are bits of Python integers, so any number run at once. Slow
(microseconds a gate), exact, and independent of the Rust code."""
from __future__ import annotations

import gzip
import io
import random
from pathlib import Path

THREE_QUBIT = {"CCX", "CCZ"}
MAX_DECOMPRESSED_BYTES = 256 << 20
# Matches research/quantum/evaluator/src/circuit.rs::MAX_OPS so every built-in baseline
# (including BN254/BLS12-381 modinv and ecadd) can flatten while crafted bombs fail fast.
MAX_OPS = 400_000_000


def read_gzip_bounded(data: bytes, limit: int = MAX_DECOMPRESSED_BYTES, head_bytes: int | None = None) -> bytes:
    """Return plain bytes or decompress gzip bytes up to `limit`, refusing bombs before allocating.

    When `head_bytes` is set, still validates the full decompressed byte count against `limit`
    while buffering at most `head_bytes` bytes in memory.
    """
    if data[:2] != b"\x1f\x8b":
        if len(data) > limit:
            raise ValueError(f"circuit exceeds {limit} bytes")
        return data[:head_bytes] if head_bytes is not None else data
    out = bytearray()
    total = 0
    with gzip.GzipFile(fileobj=io.BytesIO(data)) as gz:
        while total <= limit:
            chunk = gz.read(min(65536, limit + 1 - total))
            if not chunk:
                break
            total += len(chunk)
            if head_bytes is None:
                out.extend(chunk)
            elif len(out) < head_bytes:
                out.extend(chunk[: head_bytes - len(out)])
    if total > limit:
        raise ValueError(f"decompressed circuit exceeds {limit} bytes")
    return bytes(out)


def flatten(text: str, max_ops: int = MAX_OPS) -> list[list[str]]:
    """Expanded operations: each a list of words, qubits as ints (q), bits as ints (b)."""
    macros: dict[str, tuple[int, list[list[str]]]] = {}
    current: tuple[str, int, list[list[str]]] | None = None
    out: list[list[str]] = []
    calls = 0
    # Memoized pre-expansion (op_count, call_count, depth) per macro so exponential macro bombs
    # are rejected in O(|source|) time and memory before allocating expanded ops.
    measured: dict[str, tuple[int, int, int]] = {}

    def measure_macro(name: str, visiting: set[str], depth: int = 0) -> tuple[int, int, int]:
        if depth > 64:
            raise ValueError("CALLs nest too deep")
        if name in measured:
            return measured[name]
        if name in visiting:
            raise ValueError("CALLs nest too deep")
        visiting.add(name)
        _, body = macros[name]
        ops_n, calls_n, max_d = 0, 0, 0
        for words in body:
            if words[0] == "CALL":
                sub_ops, sub_calls, sub_d = measure_macro(words[1], visiting, depth + 1)
                if sub_d + 1 > 64:
                    raise ValueError("CALLs nest too deep")
                ops_n += sub_ops
                calls_n += 1 + sub_calls
                if sub_d + 1 > max_d:
                    max_d = sub_d + 1
            else:
                ops_n += 1
            if ops_n > max_ops:
                raise ValueError(f"more than {max_ops} gates after expansion")
            if calls_n > max_ops:
                raise ValueError(f"more than {max_ops} macro calls during expansion")
        visiting.remove(name)
        measured[name] = (ops_n, calls_n, max_d)
        return ops_n, calls_n, max_d

    def operand(word: str, params: list[str] | None) -> str:
        if word.startswith("$"):
            if params is None:
                raise ValueError(f"{word} outside a DEF")
            return params[int(word[1:])]
        return word

    def expand(lines: list[list[str]], args: list[str], into: list[list[str]], depth: int) -> None:
        nonlocal calls
        if depth > 64:
            raise ValueError("CALLs nest too deep")
        for words in lines:
            if words[0] == "CALL":
                calls += 1
                if calls > max_ops:
                    raise ValueError(f"more than {max_ops} macro calls during expansion")
                count, body = macros[words[1]]
                bound = [operand(w, args) for w in words[2:]]
                if len(bound) != count:
                    raise ValueError(f"CALL {words[1]} takes {count} qubits")
                if len(set(bound)) != len(bound):
                    raise ValueError(f"CALL {words[1]} repeats a qubit")
                expand(body, bound, into, depth + 1)
            else:
                if len(into) >= max_ops:
                    raise ValueError(f"more than {max_ops} gates after expansion")
                into.append([operand(w, args) for w in words])

    for raw in text.splitlines():
        words = raw.split()
        words = words[: next((i for i, w in enumerate(words) if w.startswith("#")), len(words))]
        if not words:
            continue
        if words[0] == "DEF":
            current = (words[1], int(words[2]), [])
        elif words[0] == "END":
            name, count, body = current
            if name in macros:
                measured.clear()
            macros[name] = (count, body)
            current = None
        elif current is not None:
            current[2].append(words)
        else:
            if words[0] == "CALL":
                sub_ops, sub_calls, sub_d = measure_macro(words[1], set())
                if sub_d >= 64:
                    raise ValueError("CALLs nest too deep")
                if len(out) + sub_ops > max_ops:
                    raise ValueError(f"more than {max_ops} gates after expansion")
                if calls + 1 + sub_calls > max_ops:
                    raise ValueError(f"more than {max_ops} macro calls during expansion")
                expand([words], [], out, 0)
            else:
                if len(out) >= max_ops:
                    raise ValueError(f"more than {max_ops} gates after expansion")
                out.append(words)
    return out


def parse_op(words: list[str]) -> dict:
    op = {"kind": words[0], "q": [], "bit": None, "reg": None, "cond": None}
    i = 1
    while i < len(words) and words[i].startswith("q"):
        op["q"].append(int(words[i][1:]))
        i += 1
    if i < len(words) and words[i].startswith("b"):
        op["bit"] = int(words[i][1:])
        i += 1
    if i < len(words) and words[i].startswith("r"):
        op["reg"] = int(words[i][1:])
        i += 1
    if i + 1 < len(words) and words[i] == "if":
        op["cond"] = int(words[i + 1][1:])
        i += 2
    if op["kind"] == "PUSH_CONDITION" and op["cond"] is None:
        op["cond"], op["bit"] = op["bit"], None
    if i != len(words):
        raise ValueError(f"cannot read {' '.join(words)}")
    return op


class Simulation:
    """`shots` inputs at once; qubit i's value is an int whose bit s is shot s."""

    def __init__(self, ops: list[dict], shots: int, seed: int = 0) -> None:
        self.ops = ops
        self.shots = shots
        self.live = (1 << shots) - 1
        self.num_qubits = max((q for op in ops for q in op["q"]), default=-1) + 1
        self.num_bits = max((b for op in ops for b in (op["bit"], op["cond"]) if b is not None), default=-1) + 1
        self.qubits = [0] * self.num_qubits
        self.bits = [0] * self.num_bits
        self.phase = 0
        self.toffoli = 0
        self.clifford = 0
        self.random = random.Random(seed)
        # A register is qubits or classical bits (bit_registers names the latter).
        self.registers: list[list[int]] = []
        self.bit_registers: set[int] = set()
        for op in ops:
            if op["reg"] is not None:
                while len(self.registers) <= op["reg"]:
                    self.registers.append([])
                if op["kind"] == "APPEND_TO_REGISTER":
                    if op["q"]:
                        self.registers[op["reg"]].append(op["q"][0])
                    else:
                        self.registers[op["reg"]].append(op["bit"])
                        self.bit_registers.add(op["reg"])

    def set_register(self, qubits: list[int], value: int, shot: int) -> None:
        for i, q in enumerate(qubits):
            if (value >> i) & 1:
                self.qubits[q] |= 1 << shot
            else:
                self.qubits[q] &= ~(1 << shot)

    def set_bits(self, bits: list[int], value: int, shot: int) -> None:
        for i, b in enumerate(bits):
            if (value >> i) & 1:
                self.bits[b] |= 1 << shot
            else:
                self.bits[b] &= ~(1 << shot)

    def get_register(self, qubits: list[int], shot: int) -> int:
        return sum(((self.qubits[q] >> shot) & 1) << i for i, q in enumerate(qubits))

    def run(self) -> None:
        q = self.qubits
        stack: list[int] = []
        base = self.live
        rand = lambda: self.random.getrandbits(max(self.shots, 1))  # noqa: E731
        for op in self.ops:
            cond = base if op["cond"] is None else base & self.bits[op["cond"]]
            kind = op["kind"]
            if kind in THREE_QUBIT:
                self.toffoli += bin(cond).count("1")
            elif kind in ("CX", "CZ", "SWAP", "R", "HMR"):
                self.clifford += bin(cond).count("1")
            a = op["q"]
            if kind == "CCX":
                q[a[2]] ^= cond & q[a[0]] & q[a[1]]
            elif kind == "CX":
                q[a[1]] ^= cond & q[a[0]]
            elif kind == "X":
                q[a[0]] ^= cond
            elif kind == "SWAP":
                d = (q[a[0]] ^ q[a[1]]) & cond
                q[a[0]] ^= d
                q[a[1]] ^= d
            elif kind == "CCZ":
                self.phase ^= cond & q[a[0]] & q[a[1]] & q[a[2]]
            elif kind == "CZ":
                self.phase ^= cond & q[a[0]] & q[a[1]]
            elif kind == "Z":
                self.phase ^= cond & q[a[0]]
            elif kind == "NEG":
                self.phase ^= cond
            elif kind == "HMR":
                r = rand()
                self.bits[op["bit"]] = (self.bits[op["bit"]] & ~cond) ^ (r & cond)
                self.phase ^= q[a[0]] & r & cond
                q[a[0]] &= ~cond
            elif kind == "R":
                r = rand()
                self.phase ^= q[a[0]] & r & cond
                q[a[0]] &= ~cond
            elif kind == "BIT_INVERT":
                self.bits[op["bit"]] ^= cond
            elif kind == "BIT_STORE0":
                self.bits[op["bit"]] &= ~cond
            elif kind == "BIT_STORE1":
                self.bits[op["bit"]] |= cond
            elif kind == "PUSH_CONDITION":
                stack.append(base)
                base &= self.bits[op["cond"]]
            elif kind == "POP_CONDITION":
                base = stack.pop()
            elif kind in ("REGISTER", "APPEND_TO_REGISTER", "DEBUG_PRINT"):
                pass
            else:
                raise ValueError(f"unknown operation {kind}")


def load(path: str | Path, limit: int = MAX_DECOMPRESSED_BYTES) -> list[dict]:
    data = read_gzip_bounded(Path(path).read_bytes(), limit=limit)
    return [parse_op(words) for words in flatten(data.decode())]


def run_unit(ops: list[dict], inputs: list[list[int]], reference, seed: int = 0, roles: list[str] | None = None) -> dict:
    """Runs shots (one input list each) and checks the unit's contract: each register by its role
    ("in": as it was; "out": from zero to the reference; "inout": written, then the reference;
    "bits": classical, written, not read back), every other qubit |0>, no phase. With no roles,
    every register is "in" but the last, "out". `reference(*inputs)` returns the outputs in
    register order (one value, or a tuple)."""
    sim = Simulation(ops, len(inputs), seed)
    regs = sim.registers
    roles = roles or ["in"] * (len(regs) - 1) + ["out"]
    written = [i for i, role in enumerate(roles) if role != "out"]
    read = [i for i, role in enumerate(roles) if role in ("out", "inout")]
    for shot, values in enumerate(inputs):
        for i, value in zip(written, values):
            if roles[i] == "bits":
                sim.set_bits(regs[i], value, shot)
            else:
                sim.set_register(regs[i], value, shot)
    sim.run()
    in_register = {q for i, reg in enumerate(regs) if roles[i] != "bits" for q in reg}
    for shot, values in enumerate(inputs):
        for i, value in zip(written, values):
            if roles[i] == "in" and sim.get_register(regs[i], shot) != value:
                return {"ok": False, "reason": "INPUT_CHANGED", "shot": shot, "register": i}
        expected = reference(*values)
        expected = expected if isinstance(expected, tuple) else (expected,)
        for i, want in zip(read, expected):
            got = sim.get_register(regs[i], shot)
            if got != want:
                return {"ok": False, "reason": "WRONG_OUTPUT", "shot": shot, "register": i, "expected": hex(want), "got": hex(got)}
    if sim.phase & sim.live:
        return {"ok": False, "reason": "PHASE_GARBAGE"}
    for q in range(sim.num_qubits):
        if q not in in_register and sim.qubits[q] & sim.live:
            return {"ok": False, "reason": "DIRTY_ANCILLA", "qubit": q}
    return {"ok": True, "toffoli": sim.toffoli / max(len(inputs), 1), "qubits": sim.num_qubits}

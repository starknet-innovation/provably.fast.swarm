"""Kickmix to and from Qiskit and Cirq.

`to_qiskit(text)` builds a QuantumCircuit: X, CX, CCX, SWAP, Z, CZ, CCZ as themselves; HMR as
h, measure into a classical bit, reset; a gate under a condition as the same gate inside
`if_test` on that bit; R as reset. `from_qiskit(circuit)` reads one back, accepting x, cx, ccx,
swap, z, cz, ccz and the h+measure+reset triple, and refusing any other gate. `from_cirq(circuit)`
does the same for Cirq, where Qualtran's And bloq is a Toffoli and its adjoint a measured
uncompute (an X-basis measurement and a CZ fix), so a Qualtran bloq's
`as_composite_bloq().to_cirq_circuit()` can be scored on the same board.
"""
from __future__ import annotations

from pathlib import Path

from .sim import MAX_DECOMPRESSED_BYTES, flatten, parse_op, read_gzip_bounded


def read_text(path: str | Path, limit: int = MAX_DECOMPRESSED_BYTES) -> str:
    return read_gzip_bounded(Path(path).read_bytes(), limit=limit).decode()


def flat_ops(text: str) -> list[dict]:
    return [parse_op(words) for words in flatten(text)]


# --- Qiskit ---------------------------------------------------------------------------------------
def refuse_block_that_writes_its_condition(ops: list[dict]) -> None:
    """kickmix reads a block's condition once, at PUSH_CONDITION. Qiskit's if_test, written here
    around each gate, reads it again every time, so a block that writes its own condition bit
    would run differently after export."""
    conditions: list[int] = []
    for op in ops:
        if op["kind"] == "PUSH_CONDITION":
            conditions.append(op["cond"])
        elif op["kind"] == "POP_CONDITION":
            conditions.pop()
        elif op["bit"] in conditions and op["kind"] not in ("REGISTER", "APPEND_TO_REGISTER", "DEBUG_PRINT"):
            raise ValueError(f"a PUSH_CONDITION block that writes its own condition bit b{op['bit']} has no "
                             "Qiskit form here: write the bit after POP_CONDITION, or copy it to a spare bit first")


def to_qiskit(text: str):
    ops = flat_ops(text)
    refuse_block_that_writes_its_condition(ops)
    from qiskit import ClassicalRegister, QuantumCircuit, QuantumRegister

    num_qubits = max((q for op in ops for q in op["q"]), default=-1) + 1
    num_bits = max((b for op in ops for b in (op["bit"], op["cond"]) if b is not None), default=-1) + 1
    qr = QuantumRegister(max(num_qubits, 1), "q")
    cr = ClassicalRegister(max(num_bits, 1), "b")
    circuit = QuantumCircuit(qr, cr)
    conditions: list[int] = []

    def apply(op: dict) -> None:
        kind, q = op["kind"], op["q"]
        if kind == "X":
            circuit.x(q[0])
        elif kind == "Z":
            circuit.z(q[0])
        elif kind == "CX":
            circuit.cx(q[0], q[1])
        elif kind == "CZ":
            circuit.cz(q[0], q[1])
        elif kind == "SWAP":
            circuit.swap(q[0], q[1])
        elif kind == "CCX":
            circuit.ccx(q[0], q[1], q[2])
        elif kind == "CCZ":
            circuit.ccz(q[0], q[1], q[2])
        elif kind == "HMR":
            circuit.h(q[0])
            circuit.measure(q[0], op["bit"])
            circuit.reset(q[0])
        elif kind == "R":
            circuit.reset(q[0])
        elif kind == "NEG":
            circuit.global_phase += 3.141592653589793
        elif kind in ("BIT_STORE0", "BIT_STORE1"):
            # A classical bit set outright, as a store to that bit.
            circuit.store(cr[op["bit"]], kind == "BIT_STORE1")
        elif kind == "BIT_INVERT":
            from qiskit.circuit.classical import expr
            circuit.store(cr[op["bit"]], expr.logic_not(cr[op["bit"]]))
        elif kind in ("REGISTER", "APPEND_TO_REGISTER", "DEBUG_PRINT"):
            pass
        else:
            raise ValueError(f"no Qiskit form for {kind}")

    for op in ops:
        kind = op["kind"]
        if kind == "PUSH_CONDITION":
            conditions.append(op["cond"])
            continue
        if kind == "POP_CONDITION":
            conditions.pop()
            continue
        bits = list(conditions) + ([op["cond"]] if op["cond"] is not None else [])
        if not bits:
            apply(op)
            continue

        def nested(level: int) -> None:
            if level == len(bits):
                apply(op)
                return
            with circuit.if_test((cr[bits[level]], 1)):
                nested(level + 1)
        nested(0)
    return circuit


def from_qiskit(circuit) -> str:
    """A kickmix text from a Qiskit circuit of X, CX, CCX, SWAP, Z, CZ, CCZ, with an h+measure+reset
    triple read as HMR and gates inside if_test on a bit as conditioned on it."""
    index = {bit: i for i, bit in enumerate(circuit.qubits)}
    cindex = {bit: i for i, bit in enumerate(circuit.clbits)}
    lines: list[str] = []
    names = {"x": "X", "z": "Z", "cx": "CX", "cz": "CZ", "swap": "SWAP", "ccx": "CCX", "ccz": "CCZ"}
    data = list(circuit.data)
    i = 0
    while i < len(data):
        inst = data[i]
        name = inst.operation.name
        qs = [index[q] for q in inst.qubits]
        if name == "h" and i + 2 < len(data) and data[i + 1].operation.name == "measure" and data[i + 2].operation.name == "reset" \
                and [index[q] for q in data[i + 1].qubits] == qs and [index[q] for q in data[i + 2].qubits] == qs:
            lines.append(f"HMR q{qs[0]} b{cindex[data[i + 1].clbits[0]]}")
            i += 3
            continue
        if name == "reset":
            lines.append(f"R q{qs[0]}")
        elif name in names:
            lines.append(f"{names[name]} " + " ".join(f"q{q}" for q in qs))
        elif name == "if_else":
            bit, value = inst.operation.condition
            if value != 1:
                raise ValueError("only conditions on a bit being 1 are supported")
            if len(inst.operation.blocks) > 1:
                # Read as its first block alone, the else branch would vanish without a word.
                raise ValueError("an if_else with an else branch is not supported: kickmix has no else. "
                                 "Write the else branch as its own if_test on a bit that holds the opposite value")
            body = inst.operation.blocks[0]
            lines.append(f"PUSH_CONDITION b{cindex[bit]}")
            lines.extend(from_qiskit(_rebased(body, inst, circuit)).splitlines())
            lines.append("POP_CONDITION")
        elif name in ("barrier", "delay"):
            pass
        else:
            raise ValueError(f"gate {name} is not in the gate set (X, CX, CCX, SWAP, Z, CZ, CCZ, measure-uncompute)")
        i += 1
    return "\n".join(lines) + "\n"


def _rebased(body, inst, parent):
    """An if_test body's circuit with its qubits named as the parent's."""
    from qiskit import QuantumCircuit
    out = QuantumCircuit(parent.qubits, parent.clbits)
    qmap = dict(zip(body.qubits, inst.qubits))
    cmap = dict(zip(body.clbits, inst.clbits))
    for item in body.data:
        out.append(item.operation, [qmap[q] for q in item.qubits], [cmap[c] for c in item.clbits])
    return out


# --- Cirq (and Qualtran through it) ---------------------------------------------------------------
def to_cirq(text: str):
    import cirq

    ops = flat_ops(text)
    num_qubits = max((q for op in ops for q in op["q"]), default=-1) + 1
    qubits = cirq.LineQubit.range(max(num_qubits, 1))
    circuit = cirq.Circuit()
    for op in ops:
        kind, q = op["kind"], [qubits[i] for i in op["q"]]
        if op["cond"] is not None:
            raise ValueError("classically conditioned gates have no plain Cirq form; export to Qiskit")
        gate = None
        if kind == "X":
            gate = cirq.X(q[0])
        elif kind == "Z":
            gate = cirq.Z(q[0])
        elif kind == "CX":
            gate = cirq.CNOT(q[0], q[1])
        elif kind == "CZ":
            gate = cirq.CZ(q[0], q[1])
        elif kind == "SWAP":
            gate = cirq.SWAP(q[0], q[1])
        elif kind == "CCX":
            gate = cirq.TOFFOLI(q[0], q[1], q[2])
        elif kind == "CCZ":
            gate = cirq.CCZ(q[0], q[1], q[2])
        elif kind in ("HMR", "R", "PUSH_CONDITION", "POP_CONDITION"):
            raise ValueError("measured uncomputes have no plain Cirq form; export to Qiskit")
        elif kind in ("REGISTER", "APPEND_TO_REGISTER", "DEBUG_PRINT", "NEG"):
            continue
        else:
            raise ValueError(f"no Cirq form for {kind}")
        # One operation a moment, so the order written is the order read back.
        circuit.append(gate, strategy=cirq.InsertStrategy.NEW)
    return circuit


def from_cirq(circuit) -> str:
    import cirq

    order = sorted(circuit.all_qubits())
    index = {q: i for i, q in enumerate(order)}
    lines: list[str] = []
    bits = 0
    for op in circuit.all_operations():
        gate = op.gate
        qs = [index[q] for q in op.qubits]
        name = type(gate).__name__
        if gate == cirq.X:
            lines.append(f"X q{qs[0]}")
        elif gate == cirq.Z:
            lines.append(f"Z q{qs[0]}")
        elif gate == cirq.CNOT:
            lines.append(f"CX q{qs[0]} q{qs[1]}")
        elif gate == cirq.CZ:
            lines.append(f"CZ q{qs[0]} q{qs[1]}")
        elif gate == cirq.SWAP:
            lines.append(f"SWAP q{qs[0]} q{qs[1]}")
        elif gate == cirq.TOFFOLI:
            lines.append(f"CCX q{qs[0]} q{qs[1]} q{qs[2]}")
        elif gate == cirq.CCZ:
            lines.append(f"CCZ q{qs[0]} q{qs[1]} q{qs[2]}")
        elif name == "And" and getattr(gate, "uncompute", False):
            # Qualtran's And-adjoint: the target held c1 AND c2, each control as its cv asks; measure
            # the target in the X basis and fix the phase, with a control asked at 0 flipped around
            # the fix, as And flips it around its Toffoli.
            cv = (getattr(gate, "cv1", 1), getattr(gate, "cv2", 1))
            flips = [f"X q{q}" for q, v in zip(qs[:2], cv) if v == 0]
            lines += [f"HMR q{qs[2]} b{bits}", *flips, f"PUSH_CONDITION b{bits}", f"CZ q{qs[0]} q{qs[1]}", "POP_CONDITION", *flips]
            bits += 1
        elif name == "And":
            cv = (getattr(gate, "cv1", 1), getattr(gate, "cv2", 1))
            for q, v in zip(qs[:2], cv):
                if v == 0:
                    lines.append(f"X q{q}")
            lines.append(f"CCX q{qs[0]} q{qs[1]} q{qs[2]}")
            for q, v in zip(qs[:2], cv):
                if v == 0:
                    lines.append(f"X q{q}")
        elif isinstance(gate, cirq.MeasurementGate) or gate == cirq.ResetChannel():
            raise ValueError("a Z-basis measurement is not in the gate set; uncompute by an X-basis measurement (And-adjoint)")
        else:
            raise ValueError(f"gate {op} is not in the gate set (X, CNOT, TOFFOLI, SWAP, Z, CZ, CCZ, And, And-adjoint)")
    return "\n".join(lines) + "\n"


def import_file(path: str, unit: str | None) -> str:
    """A .qpy or .qasm (Qiskit) or .json (Cirq) file as kickmix text; registers follow the unit's
    default layout (its registers one after another from q0) unless the file declares them."""
    suffix = Path(path).suffix
    if suffix == ".qpy":
        from qiskit import qpy
        with open(path, "rb") as f:
            text, tool = from_qiskit(qpy.load(f)[0]), "Qiskit"
    elif suffix in (".qasm", ".qasm3"):
        from qiskit import qasm3
        text, tool = from_qiskit(qasm3.load(path)), "Qiskit"
    elif suffix == ".json":
        import cirq
        text, tool = from_cirq(cirq.read_json(path)), "Cirq"
    else:
        raise SystemExit("import reads .qpy, .qasm (OpenQASM 3) or .json (Cirq)")
    # The first line names the tool the circuit was made with; `submit` sends it, and the board shows
    # it beside the circuit's maker.
    return f"# made with {tool}, imported by qkit{f' for {unit}' if unit else ''}\n" + text


def made_with(data: bytes | str, limit: int = MAX_DECOMPRESSED_BYTES) -> str | None:
    """The tool a circuit file's first line names ("# made with Qiskit, ..."), if it names one."""
    if isinstance(data, str):
        first = data.split("\n", 1)[0]
    else:
        raw = read_gzip_bounded(data, limit=limit)
        first = raw.split(b"\n", 1)[0].decode(errors="replace")
    return next((tool for tool in ("Qiskit", "Cirq") if first.startswith(f"# made with {tool}")), None)

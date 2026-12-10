import sys
import tempfile
import types
import unittest
from contextlib import redirect_stdout
from io import StringIO
from itertools import product
from pathlib import Path
from unittest import mock

from qkit import __main__ as cli
from qkit import bridge
from qkit.sim import Simulation

TEXT = "DEF andc 3\nCCX $0 $1 $2\nEND\nCALL andc q0 q1 q2\nCX q2 q3\nHMR q2 b0\nPUSH_CONDITION b0\nCZ q0 q1\nPOP_CONDITION\nSWAP q3 q4\n"


def requires(module):
    try:
        __import__(module)
        return lambda f: f
    except ImportError:
        return unittest.skip(f"{module} is not installed")


class BridgeTest(unittest.TestCase):
    @requires("qiskit")
    def test_qiskit_round_trip(self):
        circuit = bridge.to_qiskit(TEXT)
        self.assertEqual(circuit.num_qubits, 5)
        back = bridge.from_qiskit(circuit)
        self.assertEqual(back, "CCX q0 q1 q2\nCX q2 q3\nHMR q2 b0\nPUSH_CONDITION b0\nCZ q0 q1\nPOP_CONDITION\nSWAP q3 q4\n")
        sim = Simulation(bridge.flat_ops(back), 4, 1)
        sim.qubits[0], sim.qubits[1] = 0b1100, 0b1010
        sim.run()
        self.assertEqual((sim.qubits[2], sim.qubits[4], sim.phase), (0, 0b1000, 0))

    @requires("cirq")
    def test_cirq_round_trip(self):
        plain = "CCX q0 q1 q2\nCX q2 q3\nSWAP q3 q4\nZ q0\n"
        circuit = bridge.to_cirq(plain)
        self.assertEqual(bridge.from_cirq(circuit), plain)
        with self.assertRaises(ValueError):
            bridge.to_cirq(TEXT)

    @requires("cirq")
    def test_cirq_export_is_read_back_by_import(self):
        plain = "CCX q0 q1 q2\nCX q2 q3\nSWAP q3 q4\nZ q0\n"
        with tempfile.TemporaryDirectory() as folder:
            source, out = Path(folder, "in.kmx"), Path(folder, "out.json")
            source.write_text(plain)
            self.assertEqual(cli.main(["export", str(source), "--format", "cirq", "-o", str(out)]), 0)
            self.assertEqual(bridge.import_file(str(out), None), "# made with Cirq, imported by qkit\n" + plain)


# Stand-ins with the fields the importers read, so the tests below run without Qiskit or Cirq.
class And:
    """Qualtran's And bloq as from_cirq sees it: its class name and cv1, cv2, uncompute."""

    def __init__(self, cv1: int = 1, cv2: int = 1, uncompute: bool = False) -> None:
        self.cv1, self.cv2, self.uncompute = cv1, cv2, uncompute


def fake_cirq() -> types.ModuleType:
    cirq = types.ModuleType("cirq")
    for name in ("X", "Z", "CNOT", "CZ", "SWAP", "TOFFOLI", "CCZ"):
        setattr(cirq, name, object())
    cirq.MeasurementGate = type("MeasurementGate", (), {})
    cirq.ResetChannel = object
    return cirq


def cirq_circuit(*gates) -> types.SimpleNamespace:
    ops = [types.SimpleNamespace(gate=gate, qubits=(0, 1, 2)) for gate in gates]
    return types.SimpleNamespace(all_qubits=lambda: {0, 1, 2}, all_operations=lambda: ops)


class StandInImportTest(unittest.TestCase):
    """The importers, and the Cirq export, on stand-ins with the fields they use: no Qiskit or Cirq
    needed."""

    def test_qualtran_and_adjoint_flips_a_control_asked_at_zero(self):
        # 64 shots: shot s has c1 = bit 0 of s, c2 = bit 1, so each pair of values runs 16 times,
        # each with its own measurement outcome. And then its adjoint must leave q2 at 0, no phase.
        c1 = sum(1 << s for s in range(64) if s & 1)
        c2 = sum(1 << s for s in range(64) if s & 2)
        with mock.patch.dict(sys.modules, {"cirq": fake_cirq()}):
            for cv1, cv2 in product((0, 1), repeat=2):
                with self.subTest(cv1=cv1, cv2=cv2):
                    text = bridge.from_cirq(cirq_circuit(And(cv1, cv2), And(cv1, cv2, uncompute=True)))
                    sim = Simulation(bridge.flat_ops(text), 64)
                    sim.qubits[0], sim.qubits[1] = c1, c2
                    sim.run()
                    self.assertEqual((sim.qubits[0], sim.qubits[1], sim.qubits[2], sim.phase), (c1, c2, 0, 0), text)

    def test_qiskit_if_else_with_an_else_branch_is_refused(self):
        def instruction(name, qubits=(), clbits=(), **fields):
            return types.SimpleNamespace(operation=types.SimpleNamespace(name=name, **fields), qubits=list(qubits), clbits=list(clbits))

        qubits, clbits = ["q0", "q1"], ["b0"]
        then, otherwise = object(), object()
        circuit = types.SimpleNamespace(qubits=qubits, clbits=clbits, data=[
            instruction("if_else", qubits, clbits, condition=("b0", 1), blocks=(then, otherwise))])
        with self.assertRaisesRegex(ValueError, "else branch"):
            bridge.from_qiskit(circuit)

    def test_cirq_export_writes_cirq_json(self):
        # `qkit import FILE.json` reads with cirq.read_json, so export writes what cirq.to_json returns,
        # not repr(circuit), a Python expression import cannot read.
        circuit, written = object(), '{"cirq_type": "Circuit", "moments": []}'
        calls = []

        def to_json(obj, file_or_fn=None):
            calls.append((obj, file_or_fn))
            return written

        cirq = fake_cirq()
        cirq.to_json = to_json
        with tempfile.TemporaryDirectory() as folder, mock.patch.dict(sys.modules, {"cirq": cirq}), \
                mock.patch.object(bridge, "to_cirq", return_value=circuit) as to_cirq:
            source, out = Path(folder, "in.kmx"), Path(folder, "out.json")
            source.write_text("CX q0 q1\n")
            self.assertEqual(cli.main(["export", str(source), "--format", "cirq", "-o", str(out)]), 0)
            self.assertEqual(out.read_text(), written)
            with redirect_stdout(StringIO()) as shown:
                self.assertEqual(cli.main(["export", str(source), "--format", "cirq"]), 0)
            self.assertEqual(shown.getvalue(), written)
        to_cirq.assert_called_with("CX q0 q1\n")
        self.assertEqual(calls, [(circuit, None), (circuit, None)])

    def test_export_refuses_a_block_that_writes_its_own_condition(self):
        # kickmix runs the X: the block was entered with b0 set. Qiskit would test b0 again and skip it.
        with self.assertRaisesRegex(ValueError, "its own condition bit b0"):
            bridge.to_qiskit("BIT_STORE1 b0\nPUSH_CONDITION b0\nBIT_STORE0 b0\nX q0\nPOP_CONDITION\n")
        # Writing another bit, or the same bit after the block, is fine up to the Qiskit import.
        bridge.refuse_block_that_writes_its_condition(
            bridge.flat_ops("PUSH_CONDITION b0\nBIT_STORE1 b1\nX q0\nPOP_CONDITION\nBIT_STORE0 b0\n"))



if __name__ == "__main__":
    unittest.main()

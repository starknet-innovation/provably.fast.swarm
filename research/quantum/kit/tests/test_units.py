import gzip
import hashlib
import importlib.util
import io
import random
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

from qkit.bridge import made_with
from qkit.sim import flatten, parse_op, run_unit
from qkit.units import UNITS_FILE
from qkit.units.modmul import build_modmul


KIT = Path(__file__).resolve().parents[1]


class UnitTest(unittest.TestCase):
    def test_the_kit_runs_from_the_layout_of_the_zip_the_site_serves(self):
        # export.py zips the kit as qkit-kit/ with the evaluator's files inside it, not beside it.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "qkit-kit"
            shutil.copytree(KIT / "qkit", root / "qkit", ignore=shutil.ignore_patterns("__pycache__"))
            (root / "evaluator").mkdir()
            shutil.copy2(UNITS_FILE, root / "evaluator" / "units.json")
            listed = subprocess.run([sys.executable, "-S", "-m", "qkit", "units"], cwd=root, capture_output=True, text=True)
            self.assertEqual(listed.returncode, 0, listed.stderr)
            self.assertIn("blake2s", listed.stdout)
            built = subprocess.run([sys.executable, "-S", "-m", "qkit", "build", "blake2s", "-o", "b.kmx.gz"], cwd=root, capture_output=True, text=True)
            self.assertEqual(built.returncode, 0, built.stderr)
            self.assertIn("59520 Toffolis", built.stdout)
            # The evaluator a participant builds there is the one `check` runs.
            binary = root / "evaluator" / "target" / "release" / "qeval"
            binary.parent.mkdir(parents=True)
            binary.write_text("")
            found = subprocess.run([sys.executable, "-S", "-c", "from qkit.__main__ import qeval_path; print(qeval_path())"],
                                   cwd=root, capture_output=True, text=True, env={"PATH": ""})
            self.assertEqual(found.stdout.strip(), str(binary.resolve()), found.stderr)

    def test_the_zip_the_site_serves_carries_the_mit_license(self):
        build = KIT.parent / "public" / "export.py"
        if not build.exists():
            self.skipTest("the site's build is not beside this kit (an unpacked kit zip)")
        spec = importlib.util.spec_from_file_location("quantum_site_export", build)
        site = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(site)
        _, data = site.kit_zip()
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            self.assertEqual(archive.read("qkit-kit/LICENSE"), (KIT.parent / "LICENSE").read_bytes())
        self.assertIn(b"MIT License", (KIT.parent / "LICENSE").read_bytes())

    def test_made_with_reads_the_first_line(self):
        self.assertEqual(made_with(b"# made with Qiskit, imported by qkit for blake2s\nX q0\n"), "Qiskit")
        self.assertEqual(made_with(gzip.compress(b"# made with Cirq, imported by qkit\nX q0\n")), "Cirq")
        self.assertIsNone(made_with(b"X q0\n# made with Qiskit\n"))

    def test_modmul_small(self):
        rng = random.Random(7)
        for n, p in [(8, 251), (8, 131), (9, 509), (12, 4093)]:
            c = build_modmul(p, n)
            ops = [parse_op(w) for w in flatten(c.text())]
            inputs = [[0, 0], [1, 1], [p - 1, p - 1], [p - 1, 1], [2, (p - 1) // 2]]
            inputs += [[rng.randrange(p), rng.randrange(p)] for _ in range(27)]
            result = run_unit(ops, inputs, lambda x, y: (x * y) % p)
            self.assertTrue(result["ok"], (n, p, result))
            self.assertEqual(c.toffoli, int(result["toffoli"]))
            self.assertEqual(result["qubits"], 5 * n + 5)


class Blake2sTest(unittest.TestCase):
    def test_blake2s(self):
        from qkit.units.blake2s import build_blake2s
        c = build_blake2s()
        ops = [parse_op(w) for w in flatten(c.text())]
        rng = random.Random(11)
        messages = [bytes(64), bytes([0xff] * 64), bytes(range(64))] + [rng.randbytes(64) for _ in range(13)]
        inputs = [[int.from_bytes(msg, "little")] for msg in messages]
        result = run_unit(ops, inputs, lambda m: int.from_bytes(hashlib.blake2s(m.to_bytes(64, "little")).digest(), "little"))
        self.assertTrue(result["ok"], result)
        self.assertEqual(int(result["toffoli"]), 59520)


if __name__ == "__main__":
    unittest.main()


class ModInvTest(unittest.TestCase):
    def test_modinv_small(self):
        from qkit.units.modinv import build_modinv
        rng = random.Random(5)
        for n, p in [(8, 251), (8, 131), (9, 509)]:
            c = build_modinv(p, n)
            ops = [parse_op(w) for w in flatten(c.text())]
            inputs = [[1], [2], [p - 1], [p - 2], [(p - 1) // 2], [(p + 1) // 2]] + [[rng.randrange(1, p)] for _ in range(26)]
            result = run_unit(ops, inputs, lambda x: pow(x, -1, p))
            self.assertTrue(result["ok"], (n, p, result))
            self.assertEqual(c.toffoli, int(result["toffoli"]))


class EcAddTest(unittest.TestCase):
    def test_ecadd_small(self):
        from qkit.units.ecadd import build_ecadd
        rng = random.Random(3)
        for n, p in [(8, 251), (9, 499)]:
            points = [(x, y) for x in range(p) for y in range(p) if (y * y - x ** 3 - 3) % p == 0]

            def chord(x, y, ax, ay):
                lam = (ay - y) * pow(ax - x, -1, p) % p
                rx = (lam * lam - x - ax) % p
                return rx, (lam * (x - rx) - y) % p

            inputs = []
            while len(inputs) < 40:
                (x, y), (ax, ay) = rng.choice(points), rng.choice(points)
                # The chord rule's domain: no shared x, and a sum off A's x.
                if x != ax and chord(x, y, ax, ay)[0] != ax:
                    inputs.append([x, y, ax, ay])
            c = build_ecadd(p, n)
            ops = [parse_op(w) for w in flatten(c.text())]
            result = run_unit(ops, inputs, chord, roles=["inout", "inout", "bits", "bits"])
            self.assertTrue(result["ok"], (n, p, result))
            self.assertEqual(c.toffoli, int(result["toffoli"]))
            # Outside the domain the circuit is not asked to be right: P = -2A leaves the slope behind.
            a = points[5]
            lam = 3 * a[0] * a[0] * pow(2 * a[1], -1, p) % p
            dx = (lam * lam - 2 * a[0]) % p
            minus_two_a = (dx, (-(lam * (a[0] - dx) - a[1])) % p)
            if minus_two_a[0] != a[0]:
                bad = run_unit(ops, [[*minus_two_a, *a]], lambda *v: (a[0], (-a[1]) % p), roles=["inout", "inout", "bits", "bits"])
                self.assertFalse(bad["ok"])


class PracticeTest(unittest.TestCase):
    def test_the_practice_circuit_is_wrong_on_one_x(self):
        from qkit.units import practice
        n, p = 8, 251
        c = practice.build_practice(p, n)
        ops = [parse_op(w) for w in flatten(practice.text(c))]
        key = int.from_bytes(hashlib.sha256(b"quantum.provably.fast practice").digest(), "big") % p
        fine = [[x, y] for x in range(p) if x != key for y in (1, 7, p - 1)]
        self.assertTrue(run_unit(ops, fine, lambda x, y: (x * y) % p)["ok"])
        self.assertEqual(run_unit(ops, [[key, 3]], lambda x, y: (x * y) % p)["reason"], "WRONG_OUTPUT")
        # Clean otherwise: the flipped bit is the whole fault.
        self.assertTrue(run_unit(ops, [[key, 3]], lambda x, y: ((x * y) % p) ^ 1)["ok"])

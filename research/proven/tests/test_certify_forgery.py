"""Forgery resistance and CLI usage tests for research/proven/kit/{certify,make_instance,certify_circle}.py."""
from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
KIT = ROOT / "kit"


def load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


certify = load("kit_certify_forgery", KIT / "certify.py")
circle = load("kit_certify_circle_forgery", KIT / "certify_circle.py")


class PrimalityTests(unittest.TestCase):
    def test_is_prime_exact_for_primes_composites_and_edge_cases(self):
        for p in (2, 3, 5, 7, 97, 2**31 - 1, 2**31 - 2**27 + 1, 2**31 - 2**24 + 1, 2**64 - 2**32 + 1):
            self.assertTrue(certify.is_prime(p), f"expected prime: {p}")
        for bad in (-7, 0, 1, 4, 6, 9, 15, 341, 561, 4489, 341550071728321, True, False, 3.0, "97"):
            self.assertFalse(certify.is_prime(bad), f"expected non-prime: {bad!r}")
        with self.assertRaisesRegex(ValueError, "deterministic primality bound"):
            certify.is_prime(certify.MAX_DETERMINISTIC_PRIME)
        with self.assertRaisesRegex(ValueError, "deterministic primality bound"):
            certify.check({
                "p": certify.MAX_DETERMINISTIC_PRIME, "k": 2, "A": 2,
                "domain": [1, 2, 3], "f": [0, 0, 0], "g": [0, 0, 0], "challenges": [],
            })


class CertifyForgeryTests(unittest.TestCase):
    def valid_base(self):
        return {
            "p": 97, "k": 2, "A": 3, "domain": [1, 2, 3, 4],
            "f": [0, 0, 0, 0], "g": [0, 0, 0, 0],
            "challenges": [{"z": 5, "witness": [0, 1]}],
        }

    def test_unreduced_entries_in_domain_f_g_raise_value_error(self):
        base = self.valid_base()
        p = base["p"]
        for label, change in [
            ("f[0] = p", {"f": [p, 0, 0, 0]}),
            ("g[0] = p", {"g": [p, 0, 0, 0]}),
            ("f[0] = -1", {"f": [-1, 0, 0, 0]}),
            ("domain[0] = p", {"domain": [p, 2, 3, 4]}),
            ("domain[0] = -1", {"domain": [-1, 2, 3, 4]}),
            ("bool in f", {"f": [True, 0, 0, 0]}),
            ("bool in domain", {"domain": [True, 2, 3, 4]}),
        ]:
            with self.subTest(label=label), self.assertRaisesRegex(ValueError, r"\[0, p - 1\]"):
                certify.check({**base, **change})

    def test_composite_or_non_prime_modulus_raises_value_error(self):
        base = self.valid_base()
        for p in (0, 1, 4, 6, 9, 561, True, False):
            with self.subTest(p=p), self.assertRaisesRegex(ValueError, "p must be prime"):
                certify.check({**base, "p": p})

    def test_invalid_parameters_raise_value_error(self):
        base = self.valid_base()
        for label, change in [
            ("k < 1", {"k": 0}),
            ("A < k", {"k": 3, "A": 2}),
            ("A > n", {"A": 5}),
            ("bool k", {"k": True}),
            ("bool A", {"A": True}),
        ]:
            with self.subTest(label=label), self.assertRaisesRegex(ValueError, "1 <= k <= A <= n"):
                certify.check({**base, **change})

    def test_negative_out_of_range_and_bool_witness_indices_fail(self):
        base = {
            "p": 97, "k": 2, "A": 3, "domain": [1, 2, 3, 4],
            "f": [1, 1, 1, 2], "g": [0, 0, 0, 1],
            "challenges": [
                {"z": 1, "witness": [-1, 0]},
                {"z": 2, "witness": [-4, 0]},  # Python negative-wrap alias of index 0
                {"z": 3, "witness": [0, 4]},
                {"z": 4, "witness": [True, 1]},
                {"z": 5, "witness": [[0], 1]},
            ],
        }
        bad, failures = certify.check(base)
        self.assertEqual(bad, set())
        self.assertEqual(len(failures), 5)
        for _z, reason in failures:
            self.assertEqual(reason, "the witness must be at most k distinct indices")

    def test_unreduced_or_non_int_challenge_z_fails(self):
        base = {
            "p": 97, "k": 2, "A": 3, "domain": [1, 2, 3, 4],
            "f": [1, 1, 1, 2], "g": [0, 0, 0, 1],
            "challenges": [
                {"z": 97, "witness": [0, 1]},
                {"z": 98, "witness": [0, 1]},
                {"z": -1, "witness": [0, 1]},
                {"z": True, "witness": [0, 1]},
                {"z": "5", "witness": [0, 1]},
            ],
        }
        bad, failures = certify.check(base)
        self.assertEqual(bad, set())
        self.assertEqual(len(failures), 5)
        for _z, reason in failures:
            self.assertEqual(reason, "challenge z must lie in [0, p - 1]")

    def test_valid_instance_with_A_equal_k_certifies(self):
        p = 97
        inst = {
            "p": p, "k": 2, "A": 2, "domain": [1, 2, 3, 4, 5],
            "f": [1, 1, 1, 2, 0], "g": [0, 0, 0, 1, 0],
            "challenges": [{"z": p - 1, "witness": [0, 1]}],
        }
        strict = set()
        bad, failures = certify.check(inst, strict)
        self.assertEqual(bad, {p - 1})
        self.assertEqual(strict, {p - 1})
        self.assertEqual(failures, [])


class CircleForgeryTests(unittest.TestCase):
    def test_circle_rejects_unreduced_entries_invalid_eta_and_bad_z(self):
        G = circle.power((3, 1), circle.P - 1)
        w = circle.power(G, (1 << 31) // 16)
        dom = [list(circle.power(w, j)) for j in range(16)]
        base = {
            "field": circle.P, "k": 8, "A": 10, "eta": 1, "domain_xy": dom,
            "f": [0] * 16, "g": [0] * 16, "challenges": [{"z": 1, "witness": list(range(8))}],
        }
        for change in (
            {"f": [circle.P] + [0] * 15},
            {"g": [-1] + [0] * 15},
            {"domain_xy": [[dom[0][0] + circle.P, dom[0][1]]] + dom[1:]},
        ):
            with self.assertRaisesRegex(ValueError, r"\[0, M31 - 1\]"):
                circle.check({**base, **change})
        with self.assertRaisesRegex(ValueError, "eta must be 1 or -1"):
            circle.check({**base, "eta": 0})
        bad, failures = circle.check({
            **base,
            "challenges": [
                {"z": circle.P, "witness": list(range(8))},
                {"z": -1, "witness": list(range(8))},
                {"z": True, "witness": list(range(8))},
                {"z": 1, "witness": [True] + list(range(1, 8))},
            ],
        })
        self.assertEqual(bad, set())
        self.assertEqual(len(failures), 4)


class CliUsageTests(unittest.TestCase):
    def test_missing_args_print_usage_to_stderr_and_exit_2(self):
        for script, expected in (
            (KIT / "certify.py", "Usage: python3 certify.py instance.json"),
            (KIT / "make_instance.py", "Usage: python3 make_instance.py FIELD m s d out.json"),
            (KIT / "certify_circle.py", "Usage: python3 certify_circle.py instance.json"),
        ):
            with self.subTest(script=script.name):
                res = subprocess.run([sys.executable, str(script)], capture_output=True, text=True)
                self.assertEqual(res.returncode, 2)
                self.assertIn(expected, res.stderr)
                self.assertNotIn("Traceback", res.stderr)
                self.assertNotIn("IndexError", res.stderr)

    def test_make_instance_and_certify_cli_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "inst.json"
            made = subprocess.run([sys.executable, str(KIT / "make_instance.py"), "babybear", "5", "4", "1", str(out)],
                                  capture_output=True, text=True)
            self.assertEqual(made.returncode, 0, made.stderr)
            cert = subprocess.run([sys.executable, str(KIT / "certify.py"), str(out)], capture_output=True, text=True)
            self.assertEqual(cert.returncode, 0, cert.stdout + cert.stderr)
            report = json.loads(cert.stdout)
            self.assertGreater(report["certified_distinct_bad"], 0)
            self.assertEqual(report["n_failures"], 0)


if __name__ == "__main__":
    unittest.main()

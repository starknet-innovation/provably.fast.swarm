"""The fuzzer's inputs, its Cairo tests and how it reads their results."""
from __future__ import annotations

import json
import random
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from falcon1024_eval import cairo_tests, falcon1024 as F, fuzz  # noqa: E402
from falcon1024_eval.cairo_tests import Case  # noqa: E402
from falcon1024_eval.signer import Key, Signed  # noqa: E402
from falcon1024_eval.workspace import TestOutcome  # noqa: E402

FIXTURE = Path(__file__).parent / "data" / "falcon1024_fixture.json"


class Product:
    """s1 * h from the public key alone, as a signature's hint is computed."""

    def product(self, key: Key, s1: list[int]) -> list[int]:
        return F.intt([a * b % F.Q for a, b in zip(F.ntt(s1), F.unpack_1024(key.public_key))])


def fixture() -> tuple[Key, Signed]:
    data = json.loads(FIXTURE.read_text())
    pk = [int(v, 16) for v in data["public_key"]]
    sig = [int(v, 16) for v in data["signature"]]
    return Key((), [], pk), Signed(int(data["message"]), pk, sig, 0, 0)


class Mutations(unittest.TestCase):
    def test_every_mutation_expects_the_reference_verdict_and_fits_a_vector(self):
        key, signed = fixture()
        self.assertTrue(F.verify(signed.message, signed.public_key, signed.signature).valid)
        rng, kinds = random.Random(7), set()
        for index in range(400):
            case = fuzz.mutation(rng, signed, Product(), key, f"z{index:04d}")
            kinds.add(case.name.split("_", 1)[1])
            self.assertRegex(case.name, cairo_tests.NAME)
            self.assertEqual(case.expect, F.verify(case.message, list(case.public_key), list(case.signature)).valid)
            self.assertTrue(1 <= len(case.public_key) <= 64 and 1 <= len(case.signature) <= 128)
            self.assertTrue(all(0 <= v < F.FELT_PRIME for v in (case.message, *case.public_key, *case.signature)))
        self.assertEqual(kinds, set(fuzz.LABELS))

    def test_a_rehinted_s1_keeps_the_hint_consistent(self):
        key, signed = fixture()
        s1 = F.unpack_1024(signed.signature[0:57])
        self.assertEqual(F.pack_1024(Product().product(key, s1)), signed.signature[59:116])


class Screen(unittest.TestCase):
    def test_each_rejection_is_paired_with_a_gas_baseline(self):
        source = fuzz.render([Case("a", 1, (2,), (3,), True), Case("b", 1, (2,), (4,), False)])
        self.assertIn("fn ok_a()", source)
        self.assertIn("fn no_b()", source)
        self.assertIn("fn base_b()", source)
        self.assertNotIn("fn base_a()", source)

    def test_suspects_are_disagreements_missing_tests_and_costly_rejections(self):
        checks = [Case("valid", 1, (2,), (3,), True), Case("cheap", 1, (2,), (4,), False),
                  Case("costly", 1, (2,), (5,), False), Case("gone", 1, (2,), (6,), False),
                  Case("accepted", 1, (2,), (7,), False)]
        tests = {"ok_valid": TestOutcome(False, None), "no_cheap": TestOutcome(True, 150),
                 "base_cheap": TestOutcome(True, 100), "no_costly": TestOutcome(True, 300),
                 "base_costly": TestOutcome(True, 100), "no_accepted": TestOutcome(False, None)}
        found = [case.name for case in fuzz.suspects(checks, tests, max_valid_gas=100)]
        self.assertEqual(found, ["valid", "costly", "gone", "accepted"])
        self.assertEqual([c.name for c in fuzz.suspects(checks, tests, None)], ["valid", "gone", "accepted"])


if __name__ == "__main__":
    unittest.main()

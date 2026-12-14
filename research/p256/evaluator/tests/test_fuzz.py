"""The fuzzer's inputs, its Cairo tests and how it reads their results."""
from __future__ import annotations

import json
import random
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from p256_eval import cairo_tests, fuzz, p256 as P  # noqa: E402
from p256_eval.cairo_tests import Case  # noqa: E402
from p256_eval.signer import Signed  # noqa: E402
from p256_eval.workspace import TestOutcome  # noqa: E402

FIXTURE = Path(__file__).parent / "data" / "p256_fixture.json"


def fixture() -> Signed:
    data = json.loads(FIXTURE.read_text())
    return Signed(int(data["message"]), [int(v, 16) for v in data["public_key"]], [int(v, 16) for v in data["signature"]])


class Mutations(unittest.TestCase):
    def test_every_mutation_expects_the_reference_verdict_and_fits_a_vector(self):
        signed = fixture()
        self.assertTrue(P.verify_felts(signed.message, signed.public_key, signed.signature).valid)
        rng, kinds, verdicts = random.Random(7), set(), set()
        for index in range(120):
            case = fuzz.mutation(rng, signed, f"z{index:04d}")
            kinds.add(case.name.split("_", 1)[1])
            verdicts.add(case.expect)
            self.assertRegex(case.name, cairo_tests.NAME)
            self.assertEqual(case.expect, P.verify_felts(case.message, list(case.public_key), list(case.signature)).valid)
            self.assertTrue(1 <= len(case.public_key) <= 16 and 1 <= len(case.signature) <= 16)
            self.assertTrue(all(0 <= v < P.FELT_PRIME for v in (case.message, *case.public_key, *case.signature)))
        self.assertEqual(kinds, set(fuzz.LABELS))
        # n - s keeps a signature valid, so the mutations hold both verdicts.
        self.assertEqual(verdicts, {True, False})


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

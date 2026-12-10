"""The fuzzer's inputs, its Cairo tests and how it reads their results."""
from __future__ import annotations

import random
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from mldsa87_eval import cairo_tests, fuzz, mldsa87 as M  # noqa: E402
from mldsa87_eval.cairo_tests import Case  # noqa: E402
from mldsa87_eval.workspace import TestOutcome  # noqa: E402
from tests import fixtures  # noqa: E402


class Mutations(unittest.TestCase):
    def test_every_mutation_expects_the_reference_verdict_and_fits_a_vector(self):
        signed = fixtures.signed("z_max_valid_neg")
        rng, kinds = random.Random(7), set()
        for index in range(300):
            case = fuzz.mutation(rng, signed, f"z{index:04d}")
            kinds.add(case.name.split("_", 1)[1])
            self.assertRegex(f"no_{case.name}", cairo_tests.NAME)
            self.assertEqual(case.expect, M.verify_felts(case.message, list(case.public_key), list(case.signature)).valid)
            self.assertTrue(1 <= len(case.public_key) <= 128 and 1 <= len(case.signature) <= 256)
            self.assertTrue(all(0 <= v < M.FELT_PRIME for v in (case.message, *case.public_key, *case.signature)))
        self.assertEqual(kinds, set(fuzz.LABELS))

    def test_z_edges_keep_the_rest_of_the_signature(self):
        signed = fixtures.signed("z_max_valid_neg")
        before = M.unpack_felts(signed.signature, M.SIG_BYTES)
        after = M.unpack_felts(fuzz._z(random.Random(1), signed.signature, True), M.SIG_BYTES)
        self.assertEqual((before[:64], before[4544:]), (after[:64], after[4544:]))
        changed = [i for i, (a, b) in enumerate(zip(M.z_coefficients(before), M.z_coefficients(after))) if a != b]
        self.assertLessEqual(len(changed), 1)


class Screen(unittest.TestCase):
    def test_each_rejection_is_paired_with_a_gas_baseline_and_arrays_are_typed(self):
        source = fuzz.render([Case("a", 1, (2,), (3,), True), Case("b", 1, (), (), False)])
        self.assertIn("fn ok_a()", source)
        self.assertIn("fn no_b()", source)
        self.assertIn("fn base_b()", source)
        self.assertNotIn("fn base_a()", source)
        self.assertIn("let pk: Array<felt252> = array![];", source)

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

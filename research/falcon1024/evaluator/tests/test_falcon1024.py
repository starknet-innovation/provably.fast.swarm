"""The reference verifier against the season's fixture (a falcon.py key and signature)."""
from __future__ import annotations

import json
import random
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from falcon1024_eval import falcon1024 as F  # noqa: E402

FIXTURE = json.loads((Path(__file__).parent / "data" / "falcon1024_fixture.json").read_text())
PK = [int(v, 16) for v in FIXTURE["public_key"]]
SIG = [int(v, 16) for v in FIXTURE["signature"]]
MSG = int(FIXTURE["message"])


def poly_mul(a: list[int], b: list[int]) -> list[int]:
    out = [0] * F.N
    for i, x in enumerate(a):
        if x:
            for j, y in enumerate(b):
                k = i + j
                if k < F.N:
                    out[k] = (out[k] + x * y) % F.Q
                else:
                    out[k - F.N] = (out[k - F.N] - x * y) % F.Q
    return out


class Reference(unittest.TestCase):
    def test_fixture_verifies(self):
        verdict = F.verify(MSG, PK, SIG)
        self.assertTrue(verdict.valid, verdict)
        self.assertIn(verdict.blocks, (16, 17))
        self.assertLessEqual(verdict.norm, F.SIG_BOUND)

    def test_salt_layout_matches_the_fixture(self):
        self.assertEqual(F.salt_bytes(SIG[57], SIG[58]).hex(), FIXTURE["salt_hex"])

    def test_hint_is_the_coefficient_product(self):
        h = F.intt(F.unpack_1024(PK))
        self.assertEqual(poly_mul(F.unpack_1024(SIG[0:57]), h), F.unpack_1024(SIG[59:116]))

    def test_ntt_round_trip(self):
        rng = random.Random(7)
        for n in (2, 4, 64, 1024):
            f = [rng.randrange(F.Q) for _ in range(n)]
            self.assertEqual(F.intt(F.ntt(f)), f)

    def test_tamperings_are_rejected_for_the_right_reason(self):
        self.assertEqual(F.verify(MSG + 1, PK, SIG).reason, "NORM")
        swapped = [SIG[1], SIG[0]] + SIG[2:]
        self.assertEqual(F.verify(MSG, PK, swapped).reason, "HINT")
        self.assertEqual(F.verify(MSG, PK[:56], SIG).reason, "LENGTH")
        self.assertEqual(F.verify(MSG, PK, SIG + [0]).reason, "LENGTH")
        self.assertEqual(F.verify(MSG, PK, SIG[:57] + [1 << 160] + SIG[58:]).reason, "SALT_RANGE")
        self.assertEqual(F.verify(F.FELT_PRIME, PK, SIG).reason, "MESSAGE_RANGE")

    def test_packing_is_canonical(self):
        values = F.unpack_1024(PK)
        self.assertEqual(F.pack_1024(values), PK)
        high = ~((1 << 128) - 1)
        self.assertIsNone(F.unpack_1024([(PK[0] & high) | F.Q ** 9] + PK[1:]))
        self.assertIsNone(F.unpack_1024(PK[:56] + [PK[56] + (F.Q ** 7 << 128)]))
        self.assertIsNone(F.unpack_1024(PK[:56]))
        with self.assertRaises(ValueError):
            F.pack_1024([F.Q] * F.N)

    def test_hash_to_point_block_counts(self):
        point, blocks = F.hash_to_point(MSG, F.salt_bytes(SIG[57], SIG[58]))
        self.assertEqual(len(point), F.N)
        self.assertTrue(all(0 <= c < F.Q for c in point))
        self.assertIn(blocks, (16, 17))


if __name__ == "__main__":
    unittest.main()

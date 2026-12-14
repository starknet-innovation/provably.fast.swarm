"""The check cases: each tampering and malformed input is rejected, for the reason it was built for."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from mldsa87_eval import cairo_tests, cases, mldsa87 as M  # noqa: E402
from tests import fixtures  # noqa: E402


def reason(case) -> str:
    return M.verify_felts(case.message, list(case.public_key), list(case.signature)).reason


class Built(unittest.TestCase):
    def test_tamperings_reach_the_challenge_or_the_norm(self):
        built = cases.tamperings("t", fixtures.signed("hints_75"), fixtures.other_key())
        names = [c.name.removeprefix("t_") for c in built]
        self.assertEqual(names, ["message", "c_tilde", "z_first", "z_last", "key_t1", "key_rho", "other_key", "swap",
                                 "hint_moved", "hint_dropped"])
        self.assertTrue(all(c.expect is False for c in built))
        self.assertEqual({reason(c) for c in built if c.name != "t_swap"}, {"CHALLENGE"})

    def test_malformed_inputs_fail_their_encoding_or_their_hint(self):
        built = {c.name.removeprefix("m_"): c for c in cases.malformed("m", fixtures.signed("z_max_valid_pos"))}
        self.assertTrue(all(c.expect is False for c in built.values()))
        for name in ("short_key", "long_key", "short_sig", "long_sig", "empty", "sig_felt_high", "sig_last_high",
                     "key_felt_high", "key_last_high", "sig_felt_max"):
            self.assertEqual(reason(built[name]), "MALFORMED_ENCODING", name)
        hints = [n for n in built if n.startswith("hint_")]
        self.assertEqual(hints, ["hint_count_over", "hint_counts_fall", "hint_unordered", "hint_repeated",
                                 "hint_stray_byte"])
        for name in hints:
            self.assertEqual(reason(built[name]), "HINT", name)

    def test_an_unordered_or_padded_hint_keeps_the_challenge(self):
        # Only HintBitUnpack's checks refuse these: undone, each is the valid signature again.
        built = {c.name: c for c in cases.malformed("m", fixtures.signed("z_max_valid_pos"))}
        undo = {"m_hint_unordered": lambda b: b.__setitem__(slice(cases.HINT_AT, cases.HINT_AT + 2),
                                                            bytes([b[cases.HINT_AT + 1], b[cases.HINT_AT]])),
                "m_hint_stray_byte": lambda b: b.__setitem__(cases.HINT_AT + M.OMEGA - 1, 0)}
        for name, fix in undo.items():
            case = built[name]
            sig = bytearray(M.unpack_felts(list(case.signature), M.SIG_BYTES))
            fix(sig)
            self.assertTrue(M.verify_felts(case.message, list(case.public_key), M.pack_felts(bytes(sig))).valid)

    def test_the_boundary_file_loads_with_its_names(self):
        loaded = cases.load(fixtures.BOUNDARY, "edge")
        self.assertEqual([c.name for c in loaded], [f"edge_{e['name']}" for e in fixtures.entries()])
        self.assertEqual([c.expect for c in loaded], [e["expect"] for e in fixtures.entries()])
        self.assertTrue(all(cairo_tests.NAME.match(f"no_{c.name}") for c in loaded))

    def test_a_case_the_reference_disagrees_with_raises(self):
        s = fixtures.signed("z_at_bound_pos")
        with self.assertRaises(AssertionError):
            cases.from_signed("wrong", s, True)


class ZeroKey(unittest.TestCase):
    def test_the_signature_is_valid_and_every_flip_fails_the_challenge(self):
        built = cases.zero_key("z")
        self.assertEqual(built[0].name, "z_valid")
        self.assertTrue(built[0].expect)
        self.assertEqual([c.name for c in built[1:]],
                         [f"z_c_tilde_{at}" for at in [*range(0, M.C_TILDE_BYTES, 8), M.C_TILDE_BYTES - 1]])
        self.assertEqual({reason(c) for c in built[1:]}, {"CHALLENGE"})

    def test_a_verifier_that_skips_any_lane_of_c_tilde_accepts_one_flip(self):
        built = cases.zero_key("z")
        valid = M.unpack_felts(list(built[0].signature), M.SIG_BYTES)[:M.C_TILDE_BYTES]
        for lane in range(M.C_TILDE_BYTES // 8):
            def lenient(case, skip=range(8 * lane, 8 * lane + 8)) -> bool:
                c_tilde = M.unpack_felts(list(case.signature), M.SIG_BYTES)[:M.C_TILDE_BYTES]
                return all(a == b for i, (a, b) in enumerate(zip(c_tilde, valid)) if i not in skip)
            self.assertTrue(any(lenient(c) for c in built[1:]), lane)


if __name__ == "__main__":
    unittest.main()

"""The reference against NIST's ACVP vectors for SLH-DSA-SHAKE-128s, and its felt encoding."""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from slhdsa_eval import slhdsa128s as S  # noqa: E402

ACVP = json.loads((Path(__file__).parent / "data" / "acvp_slh_dsa_shake_128s.json").read_text())
B = bytes.fromhex


class Acvp(unittest.TestCase):
    def test_keygen(self):
        for case in ACVP["keygen"]:
            sk, pk = S.keygen_internal(B(case["skSeed"]), B(case["skPrf"]), B(case["pkSeed"]))
            self.assertEqual((sk.hex().upper(), pk.hex().upper()), (case["sk"].upper(), case["pk"].upper()), case["tcId"])

    def test_sigver(self):
        for case in ACVP["sigver"]:
            sig, pk, msg = B(case["signature"]), B(case["pk"]), B(case["message"])
            got = (S.verify_internal(msg, sig, pk) if case["interface"] == "internal"
                   else S.verify(msg, sig, pk, B(case["context"])))
            self.assertEqual(got, case["testPassed"], f'tc {case["tcId"]}: {case["reason"]}')

    def test_siggen(self):
        for case in ACVP["siggen"]:
            sk, msg = B(case["sk"]), B(case["message"])
            addrnd = None if case["deterministic"] else B(case["additionalRandomness"])
            sig = (S.sign_internal(msg, sk, addrnd) if case["interface"] == "internal"
                   else S.sign(msg, sk, B(case["context"]), addrnd=addrnd, deterministic=case["deterministic"]))
            self.assertEqual(sig.hex().upper(), case["signature"].upper(), case["tcId"])


class Felts(unittest.TestCase):
    def setUp(self):
        case = next(c for c in ACVP["siggen"] if c["interface"] == "external" and c["deterministic"])
        self.sk, self.pk = B(case["sk"]), B(case["pk"])

    def test_sizes(self):
        self.assertEqual((S.SIG_BYTES, S.PK_FELTS, S.SIG_FELTS, S.LEN), (7856, 2, 254, 35))

    def test_round_trip_and_canonical(self):
        message = 0x0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCD
        sig = S.sign(S.message_bytes(message), self.sk, deterministic=True)
        pk_felts, sig_felts = S.pack_felts(self.pk), S.pack_felts(sig)
        self.assertEqual(S.verify_felts(message, pk_felts, sig_felts), S.Verdict(True, "VALID"))
        self.assertEqual(S.verify_felts(message + 1, pk_felts, sig_felts).reason, "ROOT_MISMATCH")
        # A bit above the last felt's 13 bytes, or above a full felt's 31, is a second encoding.
        for index, size in ((len(sig_felts) - 1, 13), (0, 31)):
            bent = list(sig_felts)
            bent[index] += 1 << (8 * size)
            self.assertEqual(S.verify_felts(message, pk_felts, bent).reason, "MALFORMED_ENCODING")
        self.assertEqual(S.verify_felts(message, pk_felts, sig_felts[:-1]).reason, "MALFORMED_ENCODING")
        self.assertEqual(S.verify_felts(S.FELT_PRIME, pk_felts, sig_felts).reason, "MESSAGE_NOT_A_FELT")


if __name__ == "__main__":
    unittest.main()


class Work(unittest.TestCase):
    def test_the_most_a_layer_can_take_is_510_steps(self):
        self.assertEqual(sum(S.W - 1 - d for d in S.wots_digits(bytes(S.N))), 510)

    def test_verify_work_counts_the_chain_steps_of_a_decodable_input(self):
        from slhdsa_eval import cases
        from slhdsa_eval.score import FIXTURE
        valid = next(c for c in cases.season_fixture(FIXTURE) if c.expect)
        pk, sig = list(valid.public_key), list(valid.signature)
        work = S.verify_work(valid.message, pk, sig)
        self.assertTrue(S.D * 100 < work < S.D * 510, work)
        # A tampered root changes nothing about the steps: the reference still walks every layer.
        sig[-1] ^= 1
        self.assertEqual(S.verify_work(valid.message, pk, sig), work)
        self.assertIsNone(S.verify_work(valid.message, pk, sig[:-1]))

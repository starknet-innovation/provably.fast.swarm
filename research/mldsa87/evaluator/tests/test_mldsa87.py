"""The reference against NIST's ACVP vectors, its felt encoding, and the check that decides each verdict."""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from mldsa87_eval import mldsa87 as M  # noqa: E402
from tests import fixtures  # noqa: E402

ACVP = Path(__file__).parent / "data" / "acvp_ml_dsa_87_sigver.json"


class Acvp(unittest.TestCase):
    def test_every_ml_dsa_44_case_agrees_with_nist(self):
        seen = {True: 0, False: 0}
        for group in json.loads(ACVP.read_text())["testGroups"]:
            for t in group["tests"]:
                pk, sig = bytes.fromhex(t["pk"]), bytes.fromhex(t["signature"])
                if group["signatureInterface"] == "external":
                    got = M.verify(pk, bytes.fromhex(t["message"]), sig, bytes.fromhex(t["context"]))
                elif group.get("externalMu"):
                    got = M.verify_mu(pk, bytes.fromhex(t["mu"]), sig)
                else:
                    got = M.verify_internal(pk, bytes.fromhex(t["message"]), sig)
                self.assertEqual(got, t["testPassed"], (group["tgId"], t["tcId"], t.get("reason")))
                seen[got] += 1
        self.assertEqual(seen, {True: 9, False: 36})


class Encoding(unittest.TestCase):
    def test_sizes(self):
        self.assertEqual((M.PK_BYTES, M.SIG_BYTES, M.PK_FELTS, M.SIG_FELTS), (2592, 4627, 84, 150))

    def test_round_trip_and_canonical_felts(self):
        data = bytes(range(256)) * 18 + bytes(19)
        felts = M.pack_felts(data)
        self.assertEqual(len(felts), 150)
        self.assertEqual(M.unpack_felts(felts, M.SIG_BYTES), data)
        self.assertIsNone(M.unpack_felts(felts[:-1], M.SIG_BYTES))
        self.assertIsNone(M.unpack_felts(felts + [0], M.SIG_BYTES))
        self.assertIsNone(M.unpack_felts(felts[:5] + [felts[5] | 1 << 248] + felts[6:], M.SIG_BYTES))
        self.assertIsNone(M.unpack_felts(felts[:-1] + [1 << 64], M.SIG_BYTES))
        self.assertIsNone(M.unpack_felts(felts[:-1] + [-1], M.SIG_BYTES))
        self.assertEqual(M.unpack_felts(felts[:-1] + [(1 << 64) - 1], M.SIG_BYTES)[-8:], b"\xff" * 8)

    def test_the_message_is_the_felts_32_big_endian_bytes(self):
        self.assertEqual(M.message_bytes(0x0102), bytes(30) + b"\x01\x02")
        self.assertEqual(M.verify_felts(M.FELT_PRIME, [], []).reason, "MESSAGE_NOT_A_FELT")

    def test_z_round_trip(self):
        sig = M.unpack_felts(fixtures.signed("z_max_valid_neg").signature, M.SIG_BYTES)
        z = M.z_coefficients(sig)
        self.assertEqual(M.z_bytes(z), sig[64:4544])
        self.assertEqual(max(abs(x) for x in z), M.GAMMA1 - M.BETA - 1)


class Verdicts(unittest.TestCase):
    def verdict(self, name: str, **extra) -> M.Verdict:
        s = fixtures.signed(name)
        return M.verify_felts(s.message, s.public_key, s.signature, **extra)

    def test_the_boundary_vectors(self):
        for entry in fixtures.entries():
            self.assertEqual(self.verdict(entry["name"]), M.Verdict(entry["expect"], entry["reason"]), entry["name"])
        self.assertEqual([e["reason"] for e in fixtures.entries()].count("NORM"), 2)

    def test_z_at_the_bound_fails_for_its_norm_alone(self):
        for name in ("z_at_bound_pos", "z_at_bound_neg"):
            self.assertEqual(self.verdict(name).reason, "NORM")
            self.assertTrue(self.verdict(name, norm_bound=M.GAMMA1 + 1).valid)
        self.assertEqual(self.verdict("z_max_valid_pos", norm_bound=M.GAMMA1 - M.BETA - 1).reason, "NORM")

    def test_each_check_names_itself(self):
        s = fixtures.signed("hints_75")
        sig = bytearray(M.unpack_felts(s.signature, M.SIG_BYTES))
        self.assertEqual(s.hints, M.OMEGA)
        sig[0] ^= 1
        self.assertEqual(M.verify_felts(s.message, s.public_key, M.pack_felts(bytes(sig))).reason, "CHALLENGE")
        sig[0] ^= 1
        sig[-1] = M.OMEGA + 1
        self.assertEqual(M.verify_felts(s.message, s.public_key, M.pack_felts(bytes(sig))).reason, "HINT")
        self.assertEqual(M.verify_felts(s.message, s.public_key[:-1], s.signature).reason, "MALFORMED_ENCODING")


if __name__ == "__main__":
    unittest.main()

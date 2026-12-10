"""The reference against Wycheproof's ecdsa_secp256r1_sha256 vectors, its felt encoding, and the
cases built from it."""
from __future__ import annotations

import random
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from p256_eval import cases, p256 as P, wycheproof as W  # noqa: E402
from p256_eval.signer import P256Signer  # noqa: E402

VECTORS = W.load()


class Wycheproof(unittest.TestCase):
    def test_every_vector(self):
        self.assertEqual(len(VECTORS), 484)
        for vector in VECTORS:
            if vector.signature is None:
                # Not DER: Wycheproof refuses every such encoding.
                self.assertFalse(vector.valid, vector.tc_id)
                continue
            got = P.verify_digest(vector.digest, vector.x, vector.y, *vector.signature)
            self.assertEqual(got.valid, vector.valid, f"tc {vector.tc_id}: {vector.comment} ({got.reason})")

    def test_der_is_read_strictly(self):
        good = bytes.fromhex("3006020101020102")
        self.assertEqual(W.der_signature(good), (1, 2))
        for bad in ("3007020101020102", "300602010102010200", "3081060201010201", "3006020181020102",
                    "30060201ff020102", "300702020001020102", "3106020101020102", "30800201010201020000"):
            self.assertIsNone(W.der_signature(bytes.fromhex(bad)), bad)

    def test_the_account_format_keeps_each_verdict(self):
        decodable = W.decodable(VECTORS)
        self.assertEqual((len(decodable), sum(v.valid for v in decodable)), (249, 174))
        reasons = set()
        for vector in decodable:
            message, key, signature = W.account_input(vector)
            verdict = P.verify_felts(message, key, signature)
            self.assertEqual(verdict.valid, vector.valid, vector.tc_id)
            reasons.add(verdict.reason)
        self.assertEqual(reasons, {"VALID", "SCALAR_OUT_OF_RANGE", "R_MISMATCH", "R_AT_INFINITY"})


class Felts(unittest.TestCase):
    def setUp(self):
        self.secret, (self.x, self.y) = P.keygen(random.Random(1))
        self.message = 0x0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCD
        self.r, self.s = P.sign_digest(self.message, self.secret, random.Random(2))
        self.key, self.sig = P.key_felts(self.x, self.y), P.signature_felts(self.r, self.s)

    def test_round_trip_and_both_s(self):
        self.assertEqual(P.verify_felts(self.message, self.key, self.sig), P.Verdict(True, "VALID"))
        high = P.signature_felts(self.r, P.N - self.s)
        self.assertTrue(P.verify_felts(self.message, self.key, high).valid)
        self.assertEqual(P.verify_felts(self.message + 1, self.key, self.sig).reason, "R_MISMATCH")

    def test_one_encoding(self):
        bent = [self.sig[0] + P.WORD, (self.sig[1] - 1) % P.FELT_PRIME] + self.sig[2:]
        self.assertEqual(P.verify_felts(self.message, self.key, bent).reason, "MALFORMED_ENCODING")
        self.assertEqual(P.verify_felts(self.message, self.key, self.sig[:3]).reason, "MALFORMED_ENCODING")
        self.assertEqual(P.verify_felts(self.message, self.key + [0], self.sig).reason, "MALFORMED_ENCODING")
        self.assertEqual(P.verify_felts(P.FELT_PRIME, self.key, self.sig).reason, "MESSAGE_NOT_A_FELT")

    def test_keys_and_scalars(self):
        for key in ((0, 0), (self.x, (self.y + 1) % P.P), (self.x + P.P, self.y) if self.x + P.P < 1 << 256
                    else (P.P, self.y)):
            self.assertEqual(P.verify_felts(self.message, P.key_felts(*key), self.sig).reason, "INVALID_PUBLIC_KEY")
        for r, s in ((0, self.s), (self.r, 0), (P.N, self.s), (self.r, P.N), (self.r + P.N, self.s)):
            if max(r, s) < 1 << 256:
                self.assertEqual(P.verify_felts(self.message, self.key, P.signature_felts(r, s)).reason,
                                 "SCALAR_OUT_OF_RANGE")

    def test_curve_constants(self):
        self.assertTrue(P.on_curve(*P.G))
        self.assertIsNone(P.mul(P.N, P.G))
        self.assertEqual(P.mul(P.N - 1, P.G), P.neg(P.G))
        self.assertEqual(P.add(P.G, P.G), P.mul(2, P.G))
        self.assertIsNone(P.add(P.G, P.neg(P.G)))
        self.assertFalse(P.on_curve(0, 0))
        self.assertGreater(P.N, P.FELT_PRIME)


class Work(unittest.TestCase):
    def test_work_counts_the_bits_of_u1_and_u2(self):
        signer = P256Signer(random.Random(3))
        key = signer.keygen()
        works = [P.verify_work(m, key.public_key, signer.sign(key, m).signature) for m in range(2, 34)]
        self.assertTrue(all(180 < w < 330 for w in works), works)
        # e = r and s = r / U make u1 = u2 = U, the scalar below n with the most bits set.
        most = (1 << 256) - (1 << 224) - 1
        r = 12345
        sig = P.signature_felts(r, r * pow(most, -1, P.N) % P.N)
        self.assertEqual(P.verify_work(r, key.public_key, sig), 510)
        self.assertIsNone(P.verify_work(1, key.public_key, P.signature_felts(0, 1)))
        self.assertIsNone(P.verify_work(1, [0, 0, 0, 0], key.public_key))


class Cases(unittest.TestCase):
    def test_every_family_builds_with_the_reference_verdict(self):
        signer, rng = P256Signer(random.Random(4)), random.Random(5)
        built = cases.fresh(signer, 2, rng) + cases.edges(signer, rng) + cases.wycheproof_cases()
        names = [case.name for case in built]
        self.assertEqual(len(names), len(set(names)))
        for case in built:
            self.assertEqual(P.verify_felts(case.message, list(case.public_key), list(case.signature)).valid,
                             case.expect, case.name)
        edges = {case.name: case for case in built if case.name.startswith("edge_")}
        reasons = {name: P.verify_felts(c.message, list(c.public_key), list(c.signature)).reason
                   for name, c in edges.items()}
        self.assertEqual(reasons["edge_r_at_infinity"], "R_AT_INFINITY")
        self.assertEqual(reasons["edge_large_x_near"], "R_MISMATCH")
        self.assertEqual(reasons["edge_key_zero"], "INVALID_PUBLIC_KEY")
        self.assertEqual(reasons["edge_small_x_plus_p"], "INVALID_PUBLIC_KEY")
        for name in ("edge_large_x", "edge_doubling", "edge_digest_zero", "edge_small_x_key", "edge_u1_one"):
            self.assertEqual(reasons[name], "VALID", name)

    def test_the_built_points_are_what_they_say(self):
        rng = random.Random(6)
        built = {case.name: case for case in cases.edges(P256Signer(rng), rng)}
        large = built["edge_large_x"]
        (x, y), (r, s) = P.unpack(list(large.public_key)), P.unpack(list(large.signature))
        point = P.mul_add(*P.scalars(large.message, r, s), (x, y))
        self.assertGreaterEqual(point[0], P.N)
        double = built["edge_doubling"]
        (x, y), (r, s) = P.unpack(list(double.public_key)), P.unpack(list(double.signature))
        u1, u2 = P.scalars(double.message, r, s)
        self.assertEqual(P.mul(u1, P.G), P.mul(u2, (x, y)))
        small = built["edge_small_x_key"]
        self.assertLess(P.unpack(list(small.public_key))[0] + P.P, 1 << 256)


if __name__ == "__main__":
    unittest.main()

import random
import unittest

from qkit.arith import Arith
from qkit.circuit import Circuit
from qkit.sim import Simulation, flatten, parse_op


def run(c: Circuit, writes: dict[int, int], shots: int = 1, seed: int = 1) -> Simulation:
    ops = [parse_op(w) for w in flatten(c.text())]
    sim = Simulation(ops, shots, seed)
    for q, value in writes.items():
        sim.qubits[q] = value
    sim.run()
    return sim


class ArithTest(unittest.TestCase):
    def test_add_sub_less_modadd_moddouble(self):
        n = 8
        rng = random.Random(3)
        for _ in range(40):
            a, b, m = rng.randrange(256), rng.randrange(256), rng.randrange(129, 256) | 1
            c = Circuit()
            ar = Arith(c, n)
            A, B, P = c.alloc(n), c.alloc(n), c.alloc(n)
            cin, flag, top, zero, junk, t = c.alloc(6)
            c.xs(A, a)
            c.xs(B, b)
            c.xs(P, m)
            c.call(ar.add(), *A, *B, cin, t)
            sim = run(c, {})
            self.assertEqual(sim.get_register(B, 0), (a + b) % 256)
            self.assertEqual(sim.get_register([t], 0), (a + b) >> 8)
            self.assertEqual(sim.get_register(A, 0), a)
            c2 = Circuit()
            ar2 = Arith(c2, n)
            A, B, P = c2.alloc(n), c2.alloc(n), c2.alloc(n)
            cin, flag, top, zero, junk, t = c2.alloc(6)
            c2.xs(A, a)
            c2.xs(B, b)
            c2.call(ar2.sub(), *A, *B, cin, t)
            sim = run(c2, {})
            self.assertEqual(sim.get_register(B, 0), (b - a) % 256)
            self.assertEqual(sim.get_register([t], 0), int(b < a))
            c3 = Circuit()
            ar3 = Arith(c3, n)
            A, B, P = c3.alloc(n), c3.alloc(n), c3.alloc(n)
            cin, flag, top, zero, junk, t = c3.alloc(6)
            c3.xs(A, a)
            c3.xs(B, b)
            c3.call(ar3.less(), *A, *B, cin, t)
            sim = run(c3, {})
            self.assertEqual(sim.get_register([t], 0), int(b < a))
            self.assertEqual(sim.get_register(B, 0), b)
            # modular: a, b < m
            a2, b2 = a % m, b % m
            c4 = Circuit()
            ar4 = Arith(c4, n)
            A, B, P = c4.alloc(n), c4.alloc(n), c4.alloc(n)
            cin, flag, top, zero, junk, t = c4.alloc(6)
            c4.xs(A, a2)
            c4.xs(B, b2)
            c4.xs(P, m)
            c4.call(ar4.modadd(), *A, *B, *P, cin, flag, top, zero, junk)
            c4.call(ar4.moddouble(), *B, *P, cin, flag, top, zero, junk)
            sim = run(c4, {})
            self.assertEqual(sim.get_register(B, 0), (2 * (a2 + b2)) % m, (a2, b2, m))
            self.assertEqual(sim.get_register(A, 0), a2)
            for q in [cin, flag, top, zero, junk]:
                self.assertEqual(sim.qubits[q], 0, (a2, b2, m, q))
            self.assertEqual(sim.phase, 0)

    def test_a_measured_uncompute_inside_a_subroutine(self):
        # t = a AND b, copied out and uncomputed by measurement, as one subroutine called twice: the
        # body's one classical bit serves both calls.
        for a in (0, 1):
            for b in (0, 1):
                c = Circuit()
                with c.subroutine("and_out", 4) as (pa, pb, pt, po):
                    c.and_(pa, pb, pt)
                    c.cx(pt, po)
                    c.unand(pa, pb, pt)
                A, B, T, O1, O2 = c.alloc(5)
                c.xs([A], a)
                c.xs([B], b)
                c.call("and_out", A, B, T, O1)
                c.call("and_out", A, B, T, O2)
                self.assertIn("HMR", c.text().split("END")[0])
                sim = run(c, {}, shots=64, seed=5)
                for shot in range(64):
                    self.assertEqual([sim.get_register([q], shot) for q in (O1, O2, T, A, B)], [a & b, a & b, 0, a, b])
                self.assertEqual(sim.phase, 0, "no phase left on any shot")

    def test_controlled_add(self):
        n = 6
        for ctl in (0, 1):
            for a, b in [(5, 9), (63, 1), (0, 0), (31, 33)]:
                c = Circuit()
                ar = Arith(c, n)
                C, A, B = c.alloc(1), c.alloc(n), c.alloc(n)
                cin, cout = c.alloc(2)
                c.xs(C, ctl)
                c.xs(A, a)
                c.xs(B, b)
                c.call(ar.cadd(), C[0], *A, *B, cin, cout)
                sim = run(c, {})
                self.assertEqual(sim.get_register(B, 0), (a + b) % 64 if ctl else b)
                self.assertEqual(sim.get_register([cout], 0), ((a + b) >> 6) if ctl else 0)
                self.assertEqual(sim.get_register(A, 0), a)
                self.assertEqual(sim.qubits[cin], 0)
                c.call(ar.csub(), C[0], *A, *B, cin, cout)
                sim = run(c, {})
                self.assertEqual(sim.get_register(B, 0), b)
                self.assertEqual(sim.qubits[cout], 0)


class WordAddTest(unittest.TestCase):
    def test_add_mod2n(self):
        n = 8
        for a, b in [(200, 100), (255, 255), (0, 0), (1, 254), (128, 128), (77, 33)]:
            c = Circuit()
            ar = Arith(c, n)
            A, B = c.alloc(n), c.alloc(n)
            cin = c.alloc(1)[0]
            c.xs(A, a)
            c.xs(B, b)
            c.call(ar.add_mod2n(), *A, *B, cin)
            sim = run(c, {})
            self.assertEqual(sim.get_register(B, 0), (a + b) % 256, (a, b))
            self.assertEqual(sim.get_register(A, 0), a)
            self.assertEqual(sim.qubits[cin], 0)
            c.call(c.inverse(ar.add_mod2n()), *A, *B, cin)
            sim = run(c, {})
            self.assertEqual(sim.get_register(B, 0), b)


if __name__ == "__main__":
    unittest.main()

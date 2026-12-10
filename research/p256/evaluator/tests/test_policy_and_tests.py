"""The patch surface and the generated Cairo tests."""
from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from p256_eval import attack, cairo_tests, p256 as P, policy, score, workspace  # noqa: E402
from p256_eval.cairo_tests import Case  # noqa: E402

BASELINE = Path(__file__).resolve().parents[2] / "baseline"


def patch_for(path: str, before: str | None, after: str | None) -> bytes:
    """A patch in the shape agents submit: `a/<path>` to `b/<path>`, applied with -p1; None on a side
    is no file (an addition or a deletion)."""
    with tempfile.TemporaryDirectory() as root:
        sides = []
        for side, text in (("a", before), ("b", after)):
            if text is None:
                sides.append("/dev/null")
                continue
            target = Path(root, side, path)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text)
            sides.append(f"{side}/{path}")
        done = subprocess.run(["git", "diff", "--no-index", "--no-prefix", *sides], capture_output=True, cwd=root)
        return done.stdout


class Surface(unittest.TestCase):
    def setUp(self):
        self.tree = Path(tempfile.mkdtemp())
        for path in ("crates/p256_verify/src/lib.cairo", "crates/p256_verify/src/verify.cairo",
                     "crates/p256_verify/tests/edges.cairo", "accounts/src/p256.cairo"):
            (self.tree / path).parent.mkdir(parents=True, exist_ok=True)
            (self.tree / path).write_text("fn a() {}\n")

    def test_verifier_sources_are_open(self):
        for path in ("crates/p256_verify/src/verify.cairo", "crates/p256_verify/src/field/mul.cairo"):
            before = "fn a() {}\n" if (self.tree / path).exists() else None
            result = policy.check(patch_for(path, before, "fn b() {}\n"), self.tree)
            self.assertTrue(result.ok, (path, result))

    def test_the_account_and_the_tests_are_closed(self):
        for path in ("accounts/src/p256.cairo", "crates/p256_verify/tests/edges.cairo"):
            result = policy.check(patch_for(path, "fn a() {}\n", "fn b() {}\n"), self.tree)
            self.assertEqual(result.reason, "PATCH_OUTSIDE_SURFACE", path)

    def test_a_deletion_is_refused(self):
        result = policy.check(patch_for("crates/p256_verify/src/verify.cairo", "fn a() {}\n", None), self.tree)
        self.assertEqual(result.reason, "PATCH_MODE_OR_RENAME")

    def test_empty_and_binary_and_oversized(self):
        self.assertEqual(policy.check(b"", self.tree).reason, "EMPTY")
        self.assertEqual(policy.check(b"GIT binary patch\n", self.tree).reason, "PATCH_BINARY")
        self.assertEqual(policy.check(b"x" * (policy.MAX_PATCH_BYTES + 1), self.tree).reason,
                         "PATCH_TOO_LARGE")

    def test_apply_changes_the_file(self):
        patch = patch_for("crates/p256_verify/src/lib.cairo", "fn a() {}\n", "fn b() {}\n")
        self.assertTrue(policy.apply(patch, self.tree))
        self.assertEqual((self.tree / "crates/p256_verify/src/lib.cairo").read_text(), "fn b() {}\n")

    def test_conditional_compilation_is_closed(self):
        path = "crates/p256_verify/src/lib.cairo"
        file = self.tree / path
        allowed = ("#[cfg(test)]\nmod tests {}\n", "fn a(cfg: @u8) -> u8 { *cfg }\n",
                   "// #[cfg(target: 'test')] in a comment\nfn a() {}\n")
        for text in allowed:
            file.write_text(text)
            self.assertEqual(policy.conditional(self.tree, (path,)), (), text)
        refused = ("#[cfg(target: 'test')]\nfn a() {}\n", "#[ cfg ( target : 'test' ) ]\nfn a() {}\n",
                   "#[ // split\ncfg(target: 'test')]\nfn a() {}\n",
                   "const S: felt252 = '//'; #[cfg(target: 'test')] fn a() {}\n",
                   "#[cfg(not(test))]\nfn a() {}\n", "#[cfg(feature: 'x')]\nfn a() {}\n",
                   "#[cfg(test, target: 'test')]\nfn a() {}\n")
        for text in refused:
            file.write_text(text)
            self.assertEqual(policy.conditional(self.tree, (path,)), (path,), text)


class Baseline(unittest.TestCase):
    def test_the_account_manifest_names_the_audited_list_once(self):
        # workspace.declarable adds allowed-libfuncs-deny to this line, and refuses to run without it.
        text = (BASELINE / workspace.ACCOUNTS / "Scarb.toml").read_text()
        self.assertEqual(text.count(workspace.AUDITED), 1)
        self.assertNotIn("allowed-libfuncs-deny", text)

    def test_the_surface_holds_the_verifier_alone(self):
        sources = sorted(p.relative_to(BASELINE).as_posix() for p in BASELINE.rglob("*.cairo")
                         if "target" not in p.parts)
        self.assertEqual([p for p in sources if policy._allowed(p)],
                         ["crates/p256_verify/src/lib.cairo", "crates/p256_verify/src/verify.cairo"])


class GeneratedTests(unittest.TestCase):
    def test_names_are_checked(self):
        case = Case("ok", 1, (1,), (2,), True)
        with self.assertRaises(ValueError):
            cairo_tests.render([], [case, case])
        with self.assertRaises(ValueError):
            cairo_tests.render([], [Case("Bad-Name", 1, (1,), (2,), True)])

    def test_pairs_share_inputs_and_call_validate_on_one_side(self):
        source = cairo_tests.render([Case("held0", 5, (1, 2), (3, 4), None)],
                                    [Case("reject0", 6, (1, 2), (3, 9), False)])
        self.assertEqual(source.count("fn pk_"), 1)
        score_body = source[source.index("fn score_held0()"):source.index("fn base_held0()")]
        base_body = source[source.index("fn base_held0()"):source.index("fn no_reject0()")]
        self.assertIn("__validate__", score_body)
        self.assertNotIn("__validate__", base_body)
        self.assertIn('declare("P256Account")', source)
        self.assertIn('declare("StarkAccount")', cairo_tests.render([Case("a", 5, (1,), (3, 4), None)], [],
                                                                    contract="StarkAccount"))

    def test_an_attack_on_message_zero_still_gets_a_baseline(self):
        # The probe's baseline must not assert the message is nonzero, or every attack on message 0
        # would end as PROBE_DID_NOT_RUN.
        source = cairo_tests.render_probe(Case("attack", 0, (1, 2), (3, 4), None))
        base = source[source.index("fn probe_base()"):]
        base = base[:base.index("}") + 1]
        self.assertNotIn("0x0", base)
        self.assertIn("verify_felts(0x0, pk.span(), sig.span())", source)


class MemoryKills(unittest.TestCase):
    """A build or test run the sandbox's memory limit kills is the candidate's OUT_OF_MEMORY, also
    when the process killed is a child of snforge."""

    def test_the_sandboxs_kill_counter_is_read_from_memory_events(self):
        with tempfile.TemporaryDirectory() as root:
            events = Path(root) / "memory.events"
            events.write_text("low 0\nhigh 0\nmax 4\noom 2\noom_kill 2\noom_group_kill 0\n")
            with mock.patch.object(workspace, "MEMORY_EVENTS", events):
                self.assertEqual(workspace.oom_kills(), 2)
            with mock.patch.object(workspace, "MEMORY_EVENTS", Path(root) / "absent"):
                self.assertIsNone(workspace.oom_kills())

    def test_a_kill_of_snforge_or_of_its_build_counts(self):
        self.assertTrue(workspace.killed(workspace.Run(1, "", {}, oom_killed=True)))
        self.assertTrue(workspace.killed(workspace.Run(-9, "", {})))
        self.assertFalse(workspace.killed(workspace.Run(1, "", {})))

    def test_no_results_names_whose_failure_it_is(self):
        self.assertEqual(score.no_results(workspace.Run(1, "error: could not compile", {})), ("REJECTED", "BUILD_FAILED"))
        self.assertEqual(score.no_results(workspace.Run(1, "", {}, oom_killed=True)), ("REJECTED", "OUT_OF_MEMORY"))
        self.assertEqual(score.no_results(workspace.Run(1, "", {})), ("INFRASTRUCTURE_FAILED", "SNFORGE_NO_RESULTS"))


class CostlyRejection(unittest.TestCase):
    POINTS = [(230, 1_000_000 + 230 * 9_000), (290, 1_000_000 + 290 * 9_000)]

    def test_a_double_and_add_may_pay_for_the_bits_an_input_asks(self):
        # An input with 510 bits set costs what the fit predicts: not a break.
        worst = 1_000_000 + 300 * 9_000
        allowed, per_step = attack.allowed_gas(worst, 510, self.POINTS)
        self.assertEqual(round(per_step), 9_000)
        self.assertEqual(allowed, 1_000_000 + 510 * 9_000)
        self.assertGreater(allowed, attack.COSTLY_FACTOR * worst)

    def test_a_rejection_dearer_than_its_work_still_breaks(self):
        worst = 1_000_000 + 300 * 9_000
        allowed, _ = attack.allowed_gas(worst, 510, self.POINTS)
        self.assertGreater(2 * allowed, attack.COSTLY_FACTOR * allowed)

    def test_without_a_fit_the_worst_valid_transaction_is_the_line(self):
        self.assertEqual(attack.allowed_gas(400, None, self.POINTS), (400, None))
        self.assertEqual(attack.allowed_gas(400, 500, []), (400, None))
        self.assertEqual(attack.allowed_gas(400, 250, self.POINTS)[0], 400)
        # A verifier whose cost does not grow with the bits (the syscalls) gets no allowance.
        self.assertEqual(attack.allowed_gas(400, 500, [(230, 20), (290, 20)]), (400, None))

    def test_the_probe_carries_its_measured_points(self):
        source = cairo_tests.render_probe(Case("attack", 5, (1, 2), (3, 4), None),
                                          [Case("work_lo", 6, (1, 2), (7, 8), True), Case("work_hi", 9, (1, 2), (10, 11), True)])
        for name in ("probe_true", "probe_false", "probe_base", "score_work_lo", "base_work_lo", "score_work_hi", "base_work_hi"):
            self.assertIn(f"fn {name}()", source)
        with self.assertRaises(ValueError):
            cairo_tests.render_probe(Case("attack", 5, (1, 2), (3, 4), None), [Case("base", 6, (1, 2), (7, 8), True)])

    def test_work_points_are_the_least_and_the_most_work(self):
        low, high = attack.work_points()
        work = [P.verify_work(c.message, list(c.public_key), list(c.signature)) for c in (low, high)]
        self.assertEqual((low.name, high.name, low.expect, high.expect), ("work_lo", "work_hi", True, True))
        self.assertLess(work[0], work[1])


if __name__ == "__main__":
    unittest.main()

"""The patch surface and the generated Cairo tests."""
from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from mldsa87_eval import cairo_tests, policy, score, workspace  # noqa: E402
from mldsa87_eval.cairo_tests import Case  # noqa: E402


def patch_for(path: str, before: str, after: str) -> bytes:
    """A patch in the shape agents submit: `a/<path>` to `b/<path>`, applied with -p1."""
    with tempfile.TemporaryDirectory() as root:
        for side, text in (("a", before), ("b", after)):
            target = Path(root, side, path)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text)
        done = subprocess.run(["git", "diff", "--no-index", "--no-prefix", f"a/{path}", f"b/{path}"],
                              capture_output=True, cwd=root)
        return done.stdout


class Surface(unittest.TestCase):
    def setUp(self):
        self.tree = Path(tempfile.mkdtemp())
        for path in ("crates/ml_dsa_87/src/lib.cairo", "crates/ml_dsa_87/src/sampling/lanes.cairo",
                     "crates/ml_dsa_87/tests/acvp.cairo", "crates/ml_dsa_87/Scarb.toml",
                     "crates/falcon_512/src/lib.cairo", "crates/ntt/src/lib.cairo"):
            (self.tree / path).parent.mkdir(parents=True, exist_ok=True)
            (self.tree / path).write_text("fn a() {}\n")

    def test_verifier_sources_are_open(self):
        for path in ("crates/ml_dsa_87/src/lib.cairo", "crates/ml_dsa_87/src/sampling/lanes.cairo"):
            result = policy.check(patch_for(path, "fn a() {}\n", "fn b() {}\n"), self.tree)
            self.assertTrue(result.ok, result)

    def test_tests_manifests_and_other_crates_are_closed(self):
        for path in ("crates/ml_dsa_87/tests/acvp.cairo", "crates/ml_dsa_87/Scarb.toml",
                     "crates/falcon_512/src/lib.cairo", "crates/ntt/src/lib.cairo"):
            result = policy.check(patch_for(path, "fn a() {}\n", "fn b() {}\n"), self.tree)
            self.assertEqual(result.reason, "PATCH_OUTSIDE_SURFACE", path)

    def test_empty_and_binary_and_oversized(self):
        self.assertEqual(policy.check(b"", self.tree).reason, "EMPTY")
        self.assertEqual(policy.check(b"GIT binary patch\n", self.tree).reason, "PATCH_BINARY")
        self.assertEqual(policy.check(b"x" * (policy.MAX_PATCH_BYTES + 1), self.tree).reason,
                         "PATCH_TOO_LARGE")

    def test_apply_changes_the_file(self):
        patch = patch_for("crates/ml_dsa_87/src/lib.cairo", "fn a() {}\n", "fn b() {}\n")
        self.assertTrue(policy.apply(patch, self.tree))
        self.assertEqual((self.tree / "crates/ml_dsa_87/src/lib.cairo").read_text(), "fn b() {}\n")

    def test_conditional_compilation_is_closed(self):
        path = "crates/ml_dsa_87/src/lib.cairo"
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


class GeneratedTests(unittest.TestCase):
    def test_names_are_checked(self):
        case = Case("ok", 1, (1,), (2,), True)
        with self.assertRaises(ValueError):
            cairo_tests.render([], [case, case])
        with self.assertRaises(ValueError):
            cairo_tests.render([], [Case("Bad-Name", 1, (1,), (2,), True)])

    def test_pairs_share_inputs(self):
        source = cairo_tests.render([Case("held0", 5, (1, 2), (3, 4), None)],
                                    [Case("reject0", 6, (1, 2), (3, 9), False)])
        self.assertIn("fn score_held0()", source)
        self.assertIn("fn base_held0()", source)
        self.assertIn("fn no_reject0()", source)
        self.assertIn("fn setup_pk_0()", source)
        self.assertIn("fn none_pk_0()", source)
        self.assertEqual(source.count("fn pk_"), 1)
        self.assertEqual(cairo_tests.setup_keys([Case("held0", 5, (1, 2), (3, 4), None)],
                                                [Case("reject0", 6, (7,), (3, 9), False)]), ["pk_0"])

    def test_an_attack_on_message_zero_still_gets_a_baseline(self):
        # The probe's baseline used to assert the message was nonzero, so every attack on message 0
        # ended as PROBE_DID_NOT_RUN.
        source = cairo_tests.render_probe(Case("attack", 0, (1, 2), (3, 4), None))
        base = source[source.index("fn probe_base()"):]
        base = base[:base.index("}") + 1]
        self.assertNotIn("0x0", base)
        self.assertIn("verify(0x0, pk.span(), sig.span())", source)



class MemoryLimit(unittest.TestCase):
    """mk_895683bf (2026-10-22): the sandbox's 16 GB killed snforge at six threads on all three
    attempts (INFRASTRUCTURE_FAILED / TESTS_MISSING), and again at two once requeued: its tests need
    8 GB and more each, so a killed run goes again one test at a time, in 24 GB."""

    def run_with(self, outcomes):
        threads, original = [], workspace.snforge
        def fake(tree, timeout_s, offline, count=workspace.MAX_THREADS):
            threads.append(count)
            return outcomes.pop(0)
        workspace.snforge = fake
        try:
            return workspace.run_tests(Path("/nonexistent"), 60, True), threads
        finally:
            workspace.snforge = original

    def test_a_killed_run_goes_again_with_fewer_threads(self):
        full = workspace.Run(0, "", {"score_held0": workspace.TestOutcome(True, 5)})
        outcome, threads = self.run_with([workspace.Run(-9, "", {}), full])
        self.assertEqual(threads, [workspace.MAX_THREADS, workspace.LEAN_THREADS])
        self.assertIs(outcome, full)

    def test_a_run_that_finished_or_timed_out_is_not_repeated(self):
        for first in (workspace.Run(1, "", {}), workspace.Run(-1, "", {}, timed_out=True)):
            outcome, threads = self.run_with([first])
            self.assertEqual(threads, [workspace.MAX_THREADS])
            self.assertIs(outcome, first)

    def test_killed_again_is_the_candidates_out_of_memory(self):
        self.assertEqual(score.no_results(workspace.Run(-9, "", {})), ("REJECTED", "OUT_OF_MEMORY"))
        self.assertEqual(score.no_results(workspace.Run(1, "", {})), ("INFRASTRUCTURE_FAILED", "SNFORGE_NO_RESULTS"))


class MemoryKills(unittest.TestCase):
    """A build or test run the sandbox's memory limit kills is the candidate's OUT_OF_MEMORY, also
    when the process killed is a child of snforge, as scarb's build was for fk_e1d9b691 (2026-10-27)."""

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


if __name__ == "__main__":
    unittest.main()

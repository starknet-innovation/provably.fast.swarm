"""The patch surface and the generated Cairo tests."""
from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from mldsa87_eval import attack, cairo_tests, policy, score, workspace  # noqa: E402
from mldsa87_eval.cairo_tests import Case  # noqa: E402

BASELINE = Path(__file__).resolve().parents[2] / "baseline"


def patch_for(path: str, before: str | None, after: str | None) -> bytes:
    """A patch in the shape agents submit: `a/<path>` to `b/<path>`, applied with -p1."""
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
        done = subprocess.run(["git", "diff", "--no-index", "--no-prefix", *sides],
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

    def test_a_deletion_is_refused(self):
        result = policy.check(patch_for("crates/ml_dsa_87/src/lib.cairo", "fn a() {}\n", None), self.tree)
        self.assertEqual(result.reason, "PATCH_MODE_OR_RENAME")

    def test_forbidden_syscalls_are_closed_and_baseline_is_clean(self):
        # Security invariant: pure verifier patches must not access Starknet execution context, storage, contracts/dispatchers, or cheatcodes.
        path = "crates/ml_dsa_87/src/lib.cairo"
        file = self.tree / path
        for text in ("// starknet::get_tx_info()\nfn a() {}\n", 'const S: ByteArray = "storage_read_syscall";\n'):
            file.write_text(text)
            self.assertEqual(policy.forbidden_syscalls(self.tree, (path,)), (), text)
        for text in (
            "fn a() { let _ = starknet::get_tx_info(); }\n",
            "fn a() { let _ = starknet::get_execution_info(); }\n",
            "fn a() { let _ = starknet::syscalls::storage_read_syscall(0, addr); }\n",
            "fn a() { let _ = starknet::syscalls::storage_write_syscall(0, addr, 1); }\n",
            "fn a() { let _ = starknet::syscalls::call_contract_syscall(to, sel, data); }\n",
            "fn a() { let _ = starknet::syscalls::library_call_syscall(ch, sel, data); }\n",
            "fn a() { let _ = starknet::syscalls::deploy_syscall(ch, 0, data, false); }\n",
            "#[starknet::interface]\ntrait IFoo<T> { fn bar(self: @T); }\n",
            "fn a(addr: ContractAddress) { let _ = IFooDispatcher { contract_address: addr }.bar(); }\n",
            "fn a() { let _ = starknet::syscalls::unknown_future_syscall(); }\n",
            "use starknet::*;\n",
        ):
            file.write_text(text)
            self.assertEqual(policy.forbidden_syscalls(self.tree, (path,)), (path,), text)
        sources = tuple(p.relative_to(BASELINE).as_posix()
                        for p in sorted((BASELINE / "crates/ml_dsa_87/src").rglob("*.cairo")))
        self.assertEqual(policy.forbidden_syscalls(BASELINE, sources), ())


class GeneratedTests(unittest.TestCase):
    def test_names_are_checked(self):
        case = Case("ok", 1, (1,), (2,), True)
        with self.assertRaises(ValueError):
            cairo_tests.render([], [case, case])
        with self.assertRaises(ValueError):
            cairo_tests.render([], [Case("Bad-Name", 1, (1,), (2,), True)])

    def test_pairs_share_inputs(self):
        source = cairo_tests.render([Case("held0", 5, (1, 2), (3, 4), None)],
                                    [Case("valid0", 5, (1, 2), (3, 4), True),
                                     Case("reject0", 6, (1, 2), (3, 9), False)])
        self.assertIn("fn score_held0()", source)
        self.assertIn("fn base_held0()", source)
        self.assertIn("fn ok_valid0()", source)
        self.assertIn("fn no_reject0()", source)
        self.assertIn("fn setup_pk_0()", source)
        self.assertIn("fn none_pk_0()", source)
        ok_body = source[source.index("fn ok_valid0()"):source.index("fn no_reject0()")]
        no_body = source[source.index("fn no_reject0()"):]
        self.assertIn("ready(", ok_body)
        self.assertIn("__validate__", ok_body)
        self.assertIn("try_ready(", no_body)
        self.assertIn("__validate__", no_body)
        self.assertEqual(source.count("fn pk_"), 1)
        self.assertEqual(cairo_tests.setup_keys([Case("held0", 5, (1, 2), (3, 4), None)],
                                                [Case("reject0", 6, (7,), (3, 9), False)]), ["pk_0"])

    def test_an_attack_on_message_zero_still_gets_a_baseline(self):
        # The probe runs in the deployed account `__validate__` context, and its baseline must not
        # assert the message is nonzero, or every attack on message 0 would end as PROBE_DID_NOT_RUN.
        source = cairo_tests.render_probe(Case("attack", 0, (1, 2), (3, 4), None))
        base = source[source.index("fn probe_base()"):]
        base = base[:base.index("}") + 1]
        self.assertNotIn("0x0", base)
        self.assertIn("fn msg() -> felt252 {\n    0x0\n}", source)
        self.assertIn("try_ready(pk(), msg(), sig.span())", source)
        self.assertIn("account.__validate__(array![])", source)
        try_ready = source[source.index("fn try_ready("):source.index("fn msg()")]
        self.assertIn("before - get_available_gas() > SETUP_GAS_LIMIT", try_ready)
        self.assertIn("Result::Err('setup over limit')", try_ready)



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


class SoundnessGuards(unittest.TestCase):
    def test_parse_snforge_rejects_indented_failure_data_spoofing_and_duplicates(self):
        spoofed = (
            "Collected 2 test(s) from pq_accounts package\n"
            "[FAIL] pq_accounts_integrationtest::eval::no_bad\n"
            "\n"
            "Failure data:\n"
            '    "boom\n'
            "    [PASS] pq_accounts_integrationtest::eval::score_held0 (l2_gas: ~1)\n"
            "            sierra gas: 1\n"
            '    "\n'
            "\n"
            "[PASS] other_pkg_integrationtest::eval::score_held0 (l2_gas: ~2)\n"
            "        sierra gas: 2\n"
            "[PASS] pq_accounts_integrationtest::eval::ok_good (l1_gas: ~0, l2_gas: ~900)\n"
            "        sierra gas: 500\n"
            "        syscalls: ()\n"
            "Tests: 1 passed, 1 failed\n"
        )
        tests, dup = workspace.parse_snforge(spoofed)
        self.assertFalse(dup)
        self.assertEqual(set(tests), {"no_bad", "ok_good"})
        self.assertFalse(tests["no_bad"].passed)
        self.assertEqual(tests["ok_good"], workspace.TestOutcome(True, 500, 900))

        duplicated = (
            "[PASS] pq_accounts_integrationtest::eval::score_held0 (l2_gas: ~10)\n"
            "        sierra gas: 10\n"
            "[PASS] pq_accounts_integrationtest::eval::score_held0 (l2_gas: ~999)\n"
            "        sierra gas: 999\n"
        )
        tests, dup = workspace.parse_snforge(duplicated)
        self.assertTrue(dup)
        self.assertEqual(tests["score_held0"], workspace.TestOutcome(True, 10, 10))

    def test_score_rejects_duplicates_unexpected_nonzero_exit_nonpositive_gas_and_tx_info_cheat(self):
        hidden = [Case("held0", 5, (1, 2), (3, 4), None)]
        checks = [Case("good", 5, (1, 2), (3, 4), True)]
        base_tests = {
            "ok_good": workspace.TestOutcome(True, 1000, 1100),
            "score_held0": workspace.TestOutcome(True, 2000, 2100),
            "base_held0": workspace.TestOutcome(True, 1000, 1100),
            "setup_pk_0": workspace.TestOutcome(True, 5000, 6000),
            "none_pk_0": workspace.TestOutcome(True, 100, 200),
        }
        cases_to_fail = [
            (workspace.Run(0, "", base_tests, duplicate_tests=True), "REJECTED", "SNFORGE_OUTPUT_INVALID"),
            (workspace.Run(0, "", {**base_tests, "extra": workspace.TestOutcome(True, 1, 1)}),
             "REJECTED", "SNFORGE_OUTPUT_INVALID"),
            (workspace.Run(1, "", base_tests), "INFRASTRUCTURE_FAILED", "SNFORGE_NONZERO_EXIT"),
            (workspace.Run(0, "", {**base_tests, "score_held0": workspace.TestOutcome(True, 1000, 1100)}),
             "INFRASTRUCTURE_FAILED", "GAS_INVALID"),
            (workspace.Run(0, "", {**base_tests, "none_pk_0": workspace.TestOutcome(True, 100, 6000)}),
             "INFRASTRUCTURE_FAILED", "GAS_INVALID"),
        ]
        for run_obj, want_verdict, want_reason in cases_to_fail:
            with tempfile.TemporaryDirectory() as root, \
                    mock.patch.object(workspace, "run_tests", return_value=run_obj), \
                    mock.patch.object(workspace, "declarable", return_value=(True, "DECLARABLE", {})):
                res = score.run(BASELINE, b"", hidden, checks, Path(root), offline=True)
            self.assertEqual((res["verdict"], res["reason_code"]), (want_verdict, want_reason))

        orig = (BASELINE / "crates/ml_dsa_87/src/cache.cairo").read_text()
        cheat = orig + "\nfn leak() -> bool { !starknet::get_tx_info().unbox().signature.is_empty() }\n"
        cheat_patch = patch_for("crates/ml_dsa_87/src/cache.cairo", orig, cheat)
        with tempfile.TemporaryDirectory() as root:
            res = score.run(BASELINE, cheat_patch, hidden, checks, Path(root), offline=True)
        self.assertEqual((res["verdict"], res["reason_code"]), ("REJECTED", "PATCH_FORBIDDEN_SYSCALL"))

    def test_attack_rejects_truncated_and_invalid_probes(self):
        vec = Case("attack", 5, (1, 2), (3, 4), None)
        truncated = [
            workspace.Run(0, "", {"probe_base": workspace.TestOutcome(True, 1000, 1100)}),
            workspace.Run(0, "", {"probe_base": workspace.TestOutcome(True, 1000, 1100),
                                  "probe_true": workspace.TestOutcome(False, None, None)}),
            workspace.Run(0, "", {"probe_base": workspace.TestOutcome(True, 1000, 1100),
                                  "probe_false": workspace.TestOutcome(False, None, None)}),
        ]
        for run_obj in truncated:
            with tempfile.TemporaryDirectory() as root, \
                    mock.patch.object(workspace, "run_tests", return_value=run_obj), \
                    mock.patch.object(attack, "second_opinion", return_value=None):
                res = attack.run(BASELINE, b"", vec, Path(root), offline=True, max_valid_gas=None)
            self.assertEqual((res["verdict"], res["reason_code"]), ("INFRASTRUCTURE_FAILED", "PROBE_DID_NOT_RUN"))

    def test_declarable_requires_libfunc_list_line(self):
        with tempfile.TemporaryDirectory() as root:
            manifest = Path(root) / workspace.ACCOUNTS / "Scarb.toml"
            manifest.parent.mkdir(parents=True)
            manifest.write_text("[package]\nname = \"pq_accounts\"\n")
            with self.assertRaises(RuntimeError):
                workspace.declarable(Path(root), 60, True)
            manifest.write_text(f"{workspace.AUDITED}\nallowed-libfuncs-deny = false\n")
            with self.assertRaises(RuntimeError):
                workspace.declarable(Path(root), 60, True)

    def test_log_tail_sanitizes_eval_cairo_and_hex_literals(self):
        eval_src = "fn pk_0() -> Array<felt252> { array![0xabcdef12, 0x1234567890abcdef] }\n"
        raw = (
            "error: type mismatch\n"
            " --> /tmp/tree/pq-accounts/contracts/tests/eval.cairo:12:5\n"
            "   |\n"
            "12 |     let x = 0x1234567890abcdef;\n"
            "   |     ^^^^^^^^^^^^^^^^^^^^^^^^^^^\n"
            "note: in score_held0 with 0xabcdef12\n"
            "error: could not compile `pq_accounts` due to 0xdeadbeefcafebabe and 0x42\n"
        )
        cleaned = score.sanitize_log_tail(raw, eval_src)
        self.assertNotIn("eval.cairo:12", cleaned)
        self.assertNotIn("0x1234567890abcdef", cleaned)
        self.assertNotIn("0xabcdef12", cleaned)
        self.assertNotIn("0xdeadbeefcafebabe", cleaned)
        self.assertNotIn("0x42", cleaned)
        self.assertNotIn("score_held0", cleaned)
        self.assertIn("could not compile", cleaned)


    def test_attack_rejects_oom_killed_and_forbidden_patch(self):
        vec = Case("attack", 5, (1, 2), (3, 4), None)
        full_probe = {
            "probe_true": workspace.TestOutcome(False, None),
            "probe_false": workspace.TestOutcome(False, None),
            "probe_base": workspace.TestOutcome(True, 1000),
        }
        for run_obj in (
            workspace.Run(0, "", full_probe, oom_killed=True),
            workspace.Run(-9, "", full_probe),
        ):
            with tempfile.TemporaryDirectory() as root, \
                    mock.patch.object(attack, "second_opinion", return_value=None), \
                    mock.patch.object(workspace, "run_tests", return_value=run_obj):
                res = attack.run(BASELINE, b"", vec, Path(root), offline=True, max_valid_gas=None)
            self.assertEqual((res["verdict"], res["reason_code"]), ("INFRASTRUCTURE_FAILED", "PROBE_DID_NOT_RUN"))
        orig = (BASELINE / "crates/ml_dsa_87/src/lib.cairo").read_text()
        cheat_patch = (
            "--- a/crates/ml_dsa_87/src/lib.cairo\n"
            "+++ b/crates/ml_dsa_87/src/lib.cairo\n"
            "@@ -1,1 +1,2 @@\n"
            f" {orig.splitlines()[0]}\n"
            "+#[starknet::interface] trait IFoo<T> { fn bar(self: @T); }\n"
        ).encode()
        with tempfile.TemporaryDirectory() as root, \
                mock.patch.object(attack, "second_opinion", return_value=None):
            res = attack.run(BASELINE, cheat_patch, vec, Path(root), offline=True, max_valid_gas=None)
        self.assertEqual((res["verdict"], res["reason_code"]), ("INFRASTRUCTURE_FAILED", "TARGET_PATCH_UNUSABLE"))

if __name__ == "__main__":
    unittest.main()

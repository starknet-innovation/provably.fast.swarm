"""The patch surface and the generated Cairo tests."""
from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from mldsa_eval import attack, cairo_tests, policy, score, workspace  # noqa: E402
from mldsa_eval.cairo_tests import Case  # noqa: E402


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
        for path in ("crates/ml_dsa_44/src/lib.cairo", "crates/ml_dsa_44/src/sampling/lanes.cairo",
                     "crates/ml_dsa_44/tests/acvp.cairo", "crates/ml_dsa_44/Scarb.toml",
                     "crates/falcon_512/src/lib.cairo", "crates/ntt/src/lib.cairo"):
            (self.tree / path).parent.mkdir(parents=True, exist_ok=True)
            (self.tree / path).write_text("fn a() {}\n")

    def test_verifier_sources_are_open(self):
        for path in ("crates/ml_dsa_44/src/lib.cairo", "crates/ml_dsa_44/src/sampling/lanes.cairo"):
            result = policy.check(patch_for(path, "fn a() {}\n", "fn b() {}\n"), self.tree)
            self.assertTrue(result.ok, result)

    def test_tests_manifests_and_other_crates_are_closed(self):
        for path in ("crates/ml_dsa_44/tests/acvp.cairo", "crates/ml_dsa_44/Scarb.toml",
                     "crates/falcon_512/src/lib.cairo", "crates/ntt/src/lib.cairo"):
            result = policy.check(patch_for(path, "fn a() {}\n", "fn b() {}\n"), self.tree)
            self.assertEqual(result.reason, "PATCH_OUTSIDE_SURFACE", path)

    def test_empty_and_binary_and_oversized(self):
        self.assertEqual(policy.check(b"", self.tree).reason, "EMPTY")
        self.assertEqual(policy.check(b"GIT binary patch\n", self.tree).reason, "PATCH_BINARY")
        self.assertEqual(policy.check(b"x" * (policy.MAX_PATCH_BYTES + 1), self.tree).reason,
                         "PATCH_TOO_LARGE")

    def test_apply_changes_the_file(self):
        patch = patch_for("crates/ml_dsa_44/src/lib.cairo", "fn a() {}\n", "fn b() {}\n")
        self.assertTrue(policy.apply(patch, self.tree))
        self.assertEqual((self.tree / "crates/ml_dsa_44/src/lib.cairo").read_text(), "fn b() {}\n")

    def test_conditional_compilation_is_closed(self):
        path = "crates/ml_dsa_44/src/lib.cairo"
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
        result = policy.check(patch_for("crates/ml_dsa_44/src/lib.cairo", "fn a() {}\n", None), self.tree)
        self.assertEqual(result.reason, "PATCH_MODE_OR_RENAME")

    def test_forbidden_syscalls_are_closed(self):
        # Security invariant: pure verifier patches must not access Starknet execution context, storage, contracts/dispatchers, or cheatcodes.
        path = "crates/ml_dsa_44/src/lib.cairo"
        file = self.tree / path
        file.write_text("// starknet::get_tx_info()\nfn ok() {}\n")
        self.assertEqual(policy.forbidden_syscalls(self.tree, (path,)), ())
        for text in (
            "fn a() { let _ = starknet::get_tx_info(); }\n",
            "fn a() { let _ = starknet::get_execution_info(); }\n",
            "fn a() { let _ = starknet::syscalls::storage_read_syscall(0, addr); }\n",
            "fn a() { let _ = starknet::syscalls::call_contract_syscall(to, sel, data); }\n",
            "fn a() { let _ = starknet::syscalls::deploy_syscall(ch, 0, data, false); }\n",
            "#[starknet::interface]\ntrait IFoo<T> { fn bar(self: @T); }\n",
            "fn a(addr: ContractAddress) { let _ = IFooDispatcher { contract_address: addr }.bar(); }\n",
            "fn a() { let _ = starknet::syscalls::unknown_future_syscall(); }\n",
        ):
            file.write_text(text)
            self.assertEqual(policy.forbidden_syscalls(self.tree, (path,)), (path,), text)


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
        self.assertEqual(source.count("fn pk_"), 1)

    def test_an_attack_on_message_zero_still_gets_a_baseline(self):
        # The probe's baseline used to assert the message was nonzero, so every attack on message 0
        # ended as PROBE_DID_NOT_RUN.
        source = cairo_tests.render_probe(Case("attack", 0, (1, 2), (3, 4), None))
        base = source[source.index("fn probe_base()"):]
        base = base[:base.index("}") + 1]
        self.assertNotIn("0x0", base)
        self.assertIn("MlDsa44Verifier::verify(0x0, pk.span(), sig.span())", source)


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
    def _mini_baseline(self, root: Path) -> Path:
        base = root / "base"
        (base / "crates/ml_dsa_44/src").mkdir(parents=True)
        (base / "crates/ml_dsa_44/src/lib.cairo").write_text("fn a() {}\n")
        (base / "Scarb.toml").write_text("[workspace]\nmembers = [\n]\n")
        return base

    def test_parse_snforge_rejects_indented_failure_data_spoofing_and_duplicates(self):
        spoofed = (
            "[FAIL] mldsa_eval_integrationtest::eval::no_bad\n\n"
            "Failure data:\n"
            '    "boom\n'
            "    [PASS] mldsa_eval_integrationtest::eval::score_held0 (l2_gas: ~1)\n"
            "            sierra gas: 1\n"
            '    "\n\n'
            "[PASS] other_pkg::eval::score_held0 (l2_gas: ~2)\n"
            "        sierra gas: 2\n"
            "[PASS] mldsa_eval_integrationtest::eval::ok_good (l1_gas: ~0, l2_gas: ~900)\n"
            "        sierra gas: 500\n"
            "Tests: 1 passed, 1 failed\n"
        )
        tests, dup = workspace.parse_snforge(spoofed)
        self.assertFalse(dup)
        self.assertEqual(set(tests), {"no_bad", "ok_good"})
        self.assertEqual(tests["ok_good"], workspace.TestOutcome(True, 500))

        duplicated = (
            "[PASS] mldsa_eval_integrationtest::eval::score_held0 (l2_gas: ~10)\n"
            "        sierra gas: 10\n"
            "[PASS] mldsa_eval_integrationtest::eval::score_held0 (l2_gas: ~999)\n"
            "        sierra gas: 999\n"
        )
        tests, dup = workspace.parse_snforge(duplicated)
        self.assertTrue(dup)
        self.assertEqual(tests["score_held0"], workspace.TestOutcome(True, 10))

    def test_score_rejects_duplicates_unexpected_nonzero_exit_nonpositive_gas_and_tx_info_cheat(self):
        hidden = [Case("held0", 5, (1, 2), (3, 4), None)]
        checks = [Case("good", 5, (1, 2), (3, 4), True)]
        base_tests = {
            "ok_good": workspace.TestOutcome(True, 1000),
            "score_held0": workspace.TestOutcome(True, 2000),
            "base_held0": workspace.TestOutcome(True, 1000),
        }
        for run_obj, want_v, want_r in (
            (workspace.Run(0, "", base_tests, duplicate_tests=True), "REJECTED", "SNFORGE_OUTPUT_INVALID"),
            (workspace.Run(0, "", {**base_tests, "extra": workspace.TestOutcome(True, 1)}),
             "REJECTED", "SNFORGE_OUTPUT_INVALID"),
            (workspace.Run(1, "", base_tests), "INFRASTRUCTURE_FAILED", "SNFORGE_NONZERO_EXIT"),
            (workspace.Run(0, "", {**base_tests, "score_held0": workspace.TestOutcome(True, 1000)}),
             "INFRASTRUCTURE_FAILED", "GAS_INVALID"),
        ):
            with tempfile.TemporaryDirectory() as root:
                base = self._mini_baseline(Path(root))
                with mock.patch.object(workspace, "snforge", return_value=run_obj), \
                        mock.patch.object(workspace, "declarable", return_value=(True, "DECLARABLE", {})):
                    res = score.run(base, b"", hidden, checks, Path(root) / "work", offline=True)
            self.assertEqual((res["verdict"], res["reason_code"]), (want_v, want_r))

        cheat_patch = patch_for("crates/ml_dsa_44/src/lib.cairo", "fn a() {}\n",
                                "fn a() { let _ = starknet::get_tx_info(); }\n")
        with tempfile.TemporaryDirectory() as root:
            base = self._mini_baseline(Path(root))
            res = score.run(base, cheat_patch, hidden, checks, Path(root) / "work", offline=True)
        self.assertEqual((res["verdict"], res["reason_code"]), ("REJECTED", "PATCH_FORBIDDEN_SYSCALL"))

    def test_attack_rejects_truncated_probes(self):
        vec = Case("attack", 5, (1, 2), (3, 4), None)
        for tests in (
            {"probe_base": workspace.TestOutcome(True, 1000)},
            {"probe_base": workspace.TestOutcome(True, 1000), "probe_true": workspace.TestOutcome(False, None)},
            {"probe_base": workspace.TestOutcome(True, 1000), "probe_false": workspace.TestOutcome(False, None)},
        ):
            with tempfile.TemporaryDirectory() as root:
                base = self._mini_baseline(Path(root))
                with mock.patch.object(workspace, "snforge", return_value=workspace.Run(0, "", tests)), \
                        mock.patch.object(attack, "second_opinion", return_value=None):
                    res = attack.run(base, b"", vec, Path(root) / "work", offline=True, max_valid_gas=None)
            self.assertEqual((res["verdict"], res["reason_code"]), ("INFRASTRUCTURE_FAILED", "PROBE_DID_NOT_RUN"))

    def test_declarable_requires_libfunc_list_line(self):
        with tempfile.TemporaryDirectory() as root:
            manifest = Path(root) / "pq-accounts/contracts/Scarb.toml"
            manifest.parent.mkdir(parents=True)
            manifest.write_text("[package]\nname = \"pq_accounts\"\n")
            with self.assertRaises(RuntimeError):
                workspace.declarable(Path(root), 60, True)
            manifest.write_text(f"{workspace.AUDITED}\nallowed-libfuncs-deny = false\n")
            with self.assertRaises(RuntimeError):
                workspace.declarable(Path(root), 60, True)

    def test_log_tail_sanitizes_eval_cairo_and_hex_literals(self):
        eval_src = "fn pk_0() -> Array<felt252> { array![0x1234567890abcdef] }\n"
        raw = (
            " --> /tmp/tree/mldsa_eval/tests/eval.cairo:9:1\n"
            "  |\n"
            "9 |     array![0x1234567890abcdef]\n"
            "error: could not compile `mldsa_eval` near 0xdeadbeefcafebabe and 0x42\n"
        )
        cleaned = score.sanitize_log_tail(raw, eval_src)
        self.assertNotIn("eval.cairo:9", cleaned)
        self.assertNotIn("0x1234567890abcdef", cleaned)
        self.assertNotIn("0xdeadbeefcafebabe", cleaned)
        self.assertNotIn("0x42", cleaned)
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
            with tempfile.TemporaryDirectory() as root:
                base = self._mini_baseline(Path(root))
                with mock.patch.object(workspace, "snforge", return_value=run_obj):
                    res = attack.run(base, b"", vec, Path(root) / "work", offline=True, max_valid_gas=None)
            self.assertEqual((res["verdict"], res["reason_code"]), ("INFRASTRUCTURE_FAILED", "PROBE_DID_NOT_RUN"))
        cheat_patch = (
            f"--- a/crates/ml_dsa_44/src/lib.cairo\n"
            f"+++ b/crates/ml_dsa_44/src/lib.cairo\n"
            "@@ -1,1 +1,2 @@\n"
            " pub fn ok() {}\n"
            "+#[starknet::interface] trait IFoo<T> { fn bar(self: @T); }\n"
        ).encode()
        with tempfile.TemporaryDirectory() as root:
            base = self._mini_baseline(Path(root))
            res = attack.run(base, cheat_patch, vec, Path(root) / "work", offline=True, max_valid_gas=None)
        self.assertEqual((res["verdict"], res["reason_code"]), ("INFRASTRUCTURE_FAILED", "TARGET_PATCH_UNUSABLE"))

if __name__ == "__main__":
    unittest.main()

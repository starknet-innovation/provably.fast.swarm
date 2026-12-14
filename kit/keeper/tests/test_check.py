"""deploy/check.py, the checker inside the Lean image (version 2): the parts that run without Lean.
The research copy's own suite, research/proven/tests/test_lean_checker.py, covers the rest."""
import contextlib
import importlib.util
import io
import json
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

from . import KIT
from .fakes import KeeperCase

TEMPLATE = "import MCAChallenge\ndef C : Nat := sorry\ntheorem solution : MCAChallenge.T3 C := by\n  sorry\n"
GOOD = "import MCAChallenge\ndef C : Nat := 16\ntheorem solution : MCAChallenge.T3 C := by\n  decide\n"
# The checker the keeper installs is a copy of this file; a release of the keeper alone has no research/.
RESEARCH_CHECKER = KIT.parent.parent / "research" / "proven" / "lean" / "checker" / "check.py"


def load_check():
    spec = importlib.util.spec_from_file_location("keeper_check", KIT / "deploy" / "check.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class CopyTests(unittest.TestCase):
    @unittest.skipUnless(RESEARCH_CHECKER.is_file(), "the keeper without the repository: no research copy to compare")
    def test_the_installed_checker_is_the_research_checker(self):
        self.assertEqual((KIT / "deploy" / "check.py").read_bytes(), RESEARCH_CHECKER.read_bytes(),
                         "copy research/proven/lean/checker/check.py to kit/keeper/deploy/check.py")


class CheckTests(KeeperCase):
    def setUp(self):
        super().setUp()
        self.check = load_check()
        self.pkg = self.dir / "pkg"
        (self.pkg / "challenges").mkdir(parents=True)
        (self.pkg / "challenges" / "index.json").write_text(json.dumps({"targets": {"T3": {"template": "T3.lean", "holes": ["C"]}}}))
        (self.pkg / "challenges" / "T3.lean").write_text(TEMPLATE)
        (self.pkg / "lean-toolchain").write_text("leanprover/lean4:v4.36.0\n")
        (self.pkg / "lakefile.toml").write_text('name = "pkg"\n')
        patcher = mock.patch.object(self.check, "PKG", self.pkg)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_it_is_version_2(self):
        self.assertEqual(self.check.CHECK_VERSION, 2)
        receipt = self.check.new_receipt("T3", GOOD, [])
        self.assertEqual((receipt["check_version"], receipt["toolchain"]), (2, "leanprover/lean4:v4.36.0"))

    def test_the_text_pre_check_reads_tokens(self):
        self.assertEqual(self.check.text_check("T3", GOOD, TEMPLATE, ["C"], True),
                         (True, "the statement and the holes match the template, as text", ["C : Nat := 16"], ""))
        cases = {
            "statement": (GOOD.replace("MCAChallenge.T3 C", "MCAChallenge.T3 7"), "STATEMENT_MISMATCH", "the statement differs"),
            "import": (GOOD.replace("import MCAChallenge\n", ""), "STATEMENT_MISMATCH", "the file must import MCAChallenge"),
            "sorry": (GOOD.replace(":= 16", ":= sorry"), "AXIOM_NOT_PERMITTED", "the file uses `sorry`"),
            "hole": (GOOD.replace("def C : Nat := 16\n", ""), "STATEMENT_MISMATCH", "the hole `C` is not defined"),
        }
        for label, (source, code, says) in cases.items():
            with self.subTest(label=label):
                ok, why, _, reason = self.check.text_check("T3", source, TEMPLATE, ["C"], True)
                self.assertFalse(ok)
                self.assertEqual(reason, code)
                self.assertIn(says, why)

    def test_code_that_runs_at_build_is_refused_only_where_the_build_is_not_isolated(self):
        source = GOOD + "\n#eval 1\n"
        self.assertTrue(self.check.text_check("T3", source, TEMPLATE, ["C"], True)[0])
        ok, why, _, reason = self.check.text_check("T3", source, TEMPLATE, ["C"], False)
        self.assertEqual((ok, reason), (False, "BUILD_CODE_REFUSED"))
        self.assertIn("`#eval`", why)

    def test_a_mismatch_is_rejected_before_any_build(self):
        out = io.StringIO()
        # Not root, as a developer or CI runs it: as root on a host without the image's build users
        # the checker stops before the text check.
        with mock.patch.object(sys, "argv", ["check.py", "T3"]), mock.patch.object(sys, "stdin", io.StringIO("theorem x : True := trivial\n")), \
                mock.patch.object(self.check.os, "geteuid", return_value=1000), \
                mock.patch.object(self.check, "run", side_effect=AssertionError("no build expected")), contextlib.redirect_stdout(out):
            self.assertEqual(self.check.main(), 0)
        receipt = json.loads(out.getvalue().splitlines()[-1])
        self.assertEqual((receipt["verdict"], receipt["reason_code"], receipt["toolchain"], receipt["check_version"]),
                         ("REJECTED", "STATEMENT_MISMATCH", "leanprover/lean4:v4.36.0", 2))

    def test_the_receipt_file_goes_only_into_a_directory_closed_to_everyone_else(self):
        line = json.dumps({"verdict": "CHECKED"})
        closed, open_dir, link = self.dir / "closed", self.dir / "open", self.dir / "link"
        closed.mkdir(mode=0o700)
        open_dir.mkdir(mode=0o755)
        link.symlink_to(closed)
        self.assertTrue(self.check.write_receipt(line, closed, os.getuid()))
        self.assertEqual(json.loads((closed / "receipt.json").read_text()), {"verdict": "CHECKED"})
        self.assertFalse(self.check.write_receipt(line, open_dir, os.getuid()))
        self.assertFalse(self.check.write_receipt(line, link, os.getuid()))
        self.assertFalse(self.check.write_receipt(line, self.dir / "missing", os.getuid()))
        self.assertFalse((open_dir / "receipt.json").exists())

    def test_a_job_with_siblings_places_each_as_its_own_module(self):
        job = json.dumps({"source": GOOD, "siblings": [{"name": "Helper.lean", "source": "-- helper"},
                                                       {"name": "Solution.lean", "source": "-- refused"},
                                                       {"name": "bad name.lean", "source": "-- refused"}]})
        with mock.patch.object(sys, "stdin", io.StringIO(job)):
            source, siblings = self.check.read_job()
        self.assertEqual(source, GOOD)
        toolchain = {"paths": [], "prefix": self.dir / "toolchain"}
        self.assertEqual(self.check.place_siblings(siblings, toolchain),
                         (["Helper"], ["Solution.lean: not a free module name", "bad name.lean: not a free module name"]))
        self.assertEqual((self.pkg / "Helper.lean").read_text(), "-- helper")
        self.assertIn('[[lean_lib]]\nname = "Helper"', (self.pkg / "lakefile.toml").read_text())
        with mock.patch.object(sys, "stdin", io.StringIO(GOOD)):
            self.assertEqual(self.check.read_job(), (GOOD, []))

    def test_a_sibling_may_not_take_a_module_name_the_toolchain_has(self):
        pinned = self.dir / "pinned"
        pinned.mkdir()
        (pinned / "Taken.olean").write_text("")
        toolchain = {"paths": [pinned], "prefix": self.dir / "toolchain"}
        self.assertEqual(self.check.place_siblings([{"name": "Taken.lean", "source": "x"}], toolchain),
                         ([], ["Taken.lean: not a free module name"]))


if __name__ == "__main__":
    unittest.main()

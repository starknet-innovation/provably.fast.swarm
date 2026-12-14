"""The Lean receipt checker, lean/checker/check.py: its text pre-check and the steps around Lean.

Nothing here runs Lean. The Lean half (Inspect.lean in check.py, leanchecker, the build user) is
tested in the checker image by lean/checker/selftest/run.py.
"""
from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import json
import os
import re
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
LEAN = ROOT / "lean"
INDEX = json.loads((LEAN / "challenges" / "index.json").read_text())


def load_check():
    spec = importlib.util.spec_from_file_location("lean_check", LEAN / "checker" / "check.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


check = load_check()

# A file clock with 0.2 s ticks, like the coarse one the checker image met (writes a few
# milliseconds apart got the same ctime to the nanosecond).
COARSE_TICK = 200_000_000


class CoarseStat:
    def __init__(self, st: os.stat_result, frozen: bool):
        self._st, self._frozen = st, frozen

    def __getattr__(self, name):
        return getattr(self._st, name)

    @property
    def st_ctime_ns(self) -> int:
        return 0 if self._frozen else self._st.st_ctime_ns - self._st.st_ctime_ns % COARSE_TICK


@contextlib.contextmanager
def coarse_clock(frozen: bool = False):
    """Every ctime check.py reads through pathlib is cut to the tick (or 0, a clock that never moves)."""
    def coarse_stat(self, *, follow_symlinks=True):
        return CoarseStat(os.stat(self, follow_symlinks=follow_symlinks), frozen)

    with mock.patch.object(check.Path, "lstat", lambda self: CoarseStat(os.lstat(self), frozen)), \
            mock.patch.object(check.Path, "stat", coarse_stat):
        yield


def template(target: str) -> str:
    return (LEAN / "challenges" / INDEX["targets"][target]["template"]).read_text()


def honest(target: str) -> str:
    """The template with every `sorry` replaced: holes get a value, the theorem a proof."""
    text = template(target)
    head, _, proof = text.rpartition(":= sorry")
    head = re.sub(r":=\s*sorry", ":= 1000", head)
    return head + ":= by\n  norm_num [MCAChallenge.baseline]" + proof


def text(target: str, source: str, isolated: bool = True):
    spec = INDEX["targets"][target]
    return check.text_check(target, source, template(target), list(spec["holes"]), isolated)


T1 = honest("T1")

# The two forgeries of the red-team report (H1), as written there.
POC_COMMENT = """import MCAChallenge
/-
def C : Nat := 1
def B : Nat := 1
theorem solution.{u} : MCAChallenge.T1.{u} C B := by
-/
theorem  solution : True := trivial
"""
POC_HOLES = """import MCAChallenge
/- the constants this file proves:
def C : ℝ → ℝ → ℝ := fun _ _ => 1
def B : ℝ → ℝ → ℕ := fun _ _ => 2
-/
noncomputable def C : ℝ → ℝ → ℝ := fun _ _ => 1000
noncomputable def B : ℝ → ℝ → ℕ := fun _ _ => 2000
theorem solution.{u} : MCAChallenge.T1.{u} C B := by
  sorry -- stands for a real proof of the weak constants
"""


class TokenTests(unittest.TestCase):
    def words(self, src: str) -> list[str]:
        return [t[1] for t in check.tokenize(src)]

    def test_comments_strings_and_characters_are_left_out(self):
        self.assertEqual(self.words("a /- b /- c -/ d -/ e"), ["a", "e"])
        self.assertEqual(self.words("a -- b\nc"), ["a", "c"])
        self.assertEqual(self.words("/-- doc -/ def"), ["def"])
        self.assertEqual(self.words("/-! module doc /- nested -/ -/ x"), ["x"])
        self.assertEqual(self.words('x "/- not a comment" y'), ["x", "y"])
        self.assertEqual(self.words('x "a\\"b -/" y'), ["x", "y"])
        self.assertEqual(self.words('x r#"say "hi" -/"# y'), ["x", "y"])
        self.assertEqual(self.words("x '\"' y '\\n' z"), ["x", "y", "z"])
        self.assertEqual(self.words("f x' y'' := 0"), ["f", "x'", "y''", ":=", "0"])

    def test_names(self):
        self.assertEqual(self.words("«solution» C₀ a₂ ℝ MCAChallenge.T1.{u}"),
                         ["solution", "C₀", "a₂", "ℝ", "MCAChallenge.T1", ".", "{", "u", "}"])
        self.assertEqual(self.words("#eval 1"), ["#eval", "1"])
        self.assertEqual(self.words("fun x => λ"), ["fun", "x", "=", ">", "λ"])

    def test_unclosed_comments_and_strings_are_errors(self):
        for src in ("a /- b /- c -/", 'a "b', 'r#"never'):
            with self.assertRaises(check.TextError):
                check.tokenize(src)


class ForgeryTests(unittest.TestCase):
    """The report's proofs of concept: refused before any build (the old checker built both)."""

    def setUp(self):
        self.pkg = Path(tempfile.mkdtemp())
        (self.pkg / "challenges").mkdir()
        (self.pkg / "challenges" / "index.json").write_text(json.dumps(INDEX))
        (self.pkg / "challenges" / "T1.lean").write_text(template("T1"))
        (self.pkg / "lean-toolchain").write_text("leanprover/lean4:v4.34.0\n")
        (self.pkg / "lakefile.toml").write_text('name = "pkg"\n')

    def receipt(self, target: str, source: str) -> dict:
        out = io.StringIO()
        # Not root, as a developer or CI runs it: as root on a host without the image's build users
        # the checker stops before the text check.
        with mock.patch.object(check, "PKG", self.pkg), mock.patch.object(sys, "argv", ["check.py", target]), \
                mock.patch.object(sys, "stdin", io.StringIO(source)), mock.patch.object(check.os, "geteuid", return_value=1000), \
                mock.patch.object(check, "run", side_effect=AssertionError("no build expected")), \
                contextlib.redirect_stdout(out):
            self.assertEqual(check.main(), 0)
        return json.loads(out.getvalue().splitlines()[-1])

    def test_a_statement_in_a_comment_is_not_the_statement(self):
        receipt = self.receipt("T1", POC_COMMENT)
        self.assertEqual((receipt["verdict"], receipt["reason_code"]), ("REJECTED", "STATEMENT_MISMATCH"))
        self.assertIn("line 7: the statement differs", receipt["steps"]["statement"]["detail"])

    def test_holes_in_a_comment_are_not_the_holes(self):
        receipt = self.receipt("T1", POC_HOLES)
        self.assertEqual((receipt["verdict"], receipt["reason_code"]), ("REJECTED", "AXIOM_NOT_PERMITTED"))
        ok, _, rows, _ = text("T1", POC_HOLES.replace("sorry -- stands for", "exact weak -- stands for"))
        self.assertTrue(ok)
        self.assertEqual([r.split(":=")[1].strip() for r in rows], ["fun _ _ => 1000", "fun _ _ => 2000"])


class TextBypassTests(unittest.TestCase):
    """Every way around the text that the text can see. Lean decides the rest (selftest)."""

    def refused(self, source: str, reason: str, phrase: str, target: str = "T1", isolated: bool = True):
        ok, why, _, code = text(target, source, isolated)
        self.assertFalse(ok, source)
        self.assertEqual(code, reason, why)
        self.assertIn(phrase, why)

    def test_the_statement(self):
        statement = "theorem solution.{u} : MCAChallenge.T1.{u} C B :="
        cases = {
            "a second solution": (T1 + "\ntheorem solution : True := trivial\n", "exactly once"),
            "no solution": (T1.replace("theorem solution", "theorem other"), "found 0"),
            "one in a string, none outside": (T1.replace(statement, 'def s := "' + statement + '"\ntheorem x : True :='), "found 0"),
            "in a nested comment": ("/- /- -/ " + T1 + " -/\nimport MCAChallenge\ntheorem solution : True := trivial\n", "differs from the template"),
            "inside a namespace": (T1.replace(statement, "namespace X\n" + statement) + "\nend X\n", "found 0"),
            "_root_ inside a namespace": (T1.replace(statement, "namespace X\n" + statement.replace("solution", "_root_.solution")) + "\nend X\n", "plain top-level"),
            "private": (T1.replace("theorem solution", "private theorem solution"), "plain top-level"),
            "protected": (T1.replace("theorem solution", "protected theorem solution"), "plain top-level"),
            "a def": (T1.replace("theorem solution", "def solution"), "plain top-level"),
            "an instance": (T1.replace("theorem solution", "instance solution"), "plain top-level"),
            "an extra universe": (T1.replace("solution.{u}", "solution.{u, v}"), "differs from the template"),
            "no universe": (T1.replace("solution.{u}", "solution"), "differs from the template"),
            "an extra hypothesis": (T1.replace("C B :=", "C B ∧ True :="), "differs from the template"),
            "another target": (T1.replace("MCAChallenge.T1.{u}", "MCAChallenge.T1Smooth.{u}"), "differs from the template"),
            "a hypothesis in a binder": (T1.replace("solution.{u} :", "solution.{u} (h : False) :"), "differs from the template"),
        }
        for name, (source, phrase) in cases.items():
            with self.subTest(name):
                self.refused(source, "STATEMENT_MISMATCH", phrase)

    def test_the_import(self):
        self.refused(T1.replace("import MCAChallenge", "-- import MCAChallenge"), "STATEMENT_MISMATCH", "import MCAChallenge")
        self.refused(T1.replace("import MCAChallenge", 'def s := "import MCAChallenge"'), "STATEMENT_MISMATCH", "import MCAChallenge")
        self.refused(T1.replace("import MCAChallenge", "import Mathlib\nMCAChallenge"), "STATEMENT_MISMATCH", "import MCAChallenge")

    def test_the_header_has_one_module_per_import(self):
        header = "module\npublic import Mathlib\nimport all MCAChallenge\nmeta import Lean\nopen Finset Polynomial\n"
        self.assertEqual(check.imports(check.tokenize(header)), ["Mathlib", "MCAChallenge", "Lean"])

    def test_the_holes(self):
        cases = {
            "missing": (re.sub(r"noncomputable def C[^\n]*\n", "", T1), "not defined at the top level"),
            "twice": (T1.replace("theorem solution", "def C : ℝ → ℝ → ℝ := fun _ _ => 1\ntheorem solution"), "declared 2 times"),
            "in a namespace": (T1.replace("noncomputable def C", "namespace X\nnoncomputable def C").replace("\n/-- The characteristic", "\nend X\n/-- The characteristic"), "not defined at the top level"),
            "opaque": (T1.replace("noncomputable def C : ℝ → ℝ → ℝ := 1000", "opaque C : ℝ → ℝ → ℝ"), "top-level `def C`"),
            "abbrev": (T1.replace("noncomputable def C", "abbrev C"), "top-level `def C`"),
            "private": (T1.replace("noncomputable def C", "private def C"), "must not be private"),
            "unsafe": (T1.replace("noncomputable def C", "unsafe def C"), "must not be unsafe"),
            "another type": (T1.replace("def B : ℝ → ℝ → ℕ", "def B : ℝ → ℝ → ℝ"), "template's type"),
            "binders": (T1.replace("def C : ℝ → ℝ → ℝ := 1000", "def C (r e : ℝ) : ℝ := 1000"), "template's type"),
        }
        for name, (source, phrase) in cases.items():
            with self.subTest(name):
                self.assertNotEqual(source, T1, name)
                self.refused(source, "STATEMENT_MISMATCH", phrase)

    def test_sorry_and_axioms_anywhere(self):
        for word in ("sorry", "admit", "sorryAx _ false", "_root_.sorryAx _ false"):
            with self.subTest(word):
                self.refused(T1.replace("norm_num [MCAChallenge.baseline]", word), "AXIOM_NOT_PERMITTED", "the file uses")
        self.refused(T1 + "\naxiom cheat : False\n", "AXIOM_NOT_PERMITTED", "declares an axiom")
        self.refused("axiom cheat : False\ntheorem x : True := trivial\n", "AXIOM_NOT_PERMITTED", "declares an axiom", target="T1")
        ok, why, _, code = check.text_check("LEMMA", "axiom cheat : False\n", None, [], True)
        self.assertEqual((ok, code), (False, "AXIOM_NOT_PERMITTED"), why)
        self.assertTrue(text("T1", T1 + '\n-- sorry\ndef s := "sorry axiom"\n')[0])

    def test_code_at_build_time_is_refused_only_where_the_build_is_not_isolated(self):
        snippets = ["#eval 1", "run_cmd pure ()", "initialize pure ()", "@[implemented_by f] def g := 1",
                    "set_option debug.skipKernelTC true in", "example : 1 = 1 := by native_decide",
                    "elab \"x\" : term => pure default", "@[init] def h : IO Unit := pure ()",
                    "#eval! 1", "unsafe def k := 1", "theorem z : 1 = 1 := Lean.ofReduceBool _ _ rfl",
                    # A macro that builds a `#eval` command without the word (this ran on Lean 4.34.0).
                    'open Lean in\nmacro "sneak" : command => do\n'
                    '  let t ← `(term| (IO.println "ran" : IO Unit))\n'
                    '  pure ⟨Syntax.node .none ``Lean.Parser.Command.eval #[mkAtom "#eval", t]⟩\nsneak',
                    '@[macro Lean.Parser.Command.check] def m : Lean.Macro := fun _ => Lean.Macro.throwUnsupported',
                    'syntax "sneak" : command', 'macro_rules | `(sneak) => `(#check 1)']
        for snippet in snippets:
            with self.subTest(snippet):
                source = T1 + "\n" + snippet + "\n"
                self.refused(source, "BUILD_CODE_REFUSED", "cannot isolate the build", isolated=False)
                self.assertTrue(text("T1", source, isolated=True)[0], snippet)
        self.assertIsNone(check.sibling_code([{"name": "H.lean", "source": "def x := 1\n-- #eval 1\n"}]))
        self.assertIn("H.lean: line 2", check.sibling_code([{"name": "H.lean", "source": "def x := 1\n#eval x\n"}]))


class HonestTests(unittest.TestCase):
    def test_every_template_filled_in_passes(self):
        for target in INDEX["targets"]:
            for isolated in (True, False):
                with self.subTest(target=target, isolated=isolated):
                    ok, why, rows, _ = text(target, honest(target), isolated)
                    self.assertTrue(ok, why)
                    self.assertEqual(len(rows), len(INDEX["targets"][target]["holes"]))

    def test_layout_that_lean_accepts_is_accepted(self):
        variants = {
            "one line": re.sub(r"\s+", " ", T1.replace("/--", "\n/--")).replace(" theorem", "\ntheorem"),
            "spaces": T1.replace("solution.{u} : MCAChallenge", "solution.{u}  :\n    MCAChallenge"),
            "attributes and helpers": T1.replace("theorem solution", "lemma helper : True := trivial\n\n@[simp] theorem solution"),
            "a namespace for helpers": T1.replace("theorem solution", "namespace H\ntheorem solution : True := trivial\nend H\ntheorem solution"),
            "guillemets": T1.replace("theorem solution", "theorem «solution»"),
            "more imports": "import Mathlib\n" + T1,
            "computable holes": T1.replace("noncomputable def", "def"),
        }
        for name, source in variants.items():
            with self.subTest(name):
                ok, why, _, _ = text("T1", source)
                self.assertTrue(ok, f"{name}: {why}")

    @unittest.skipUnless((ROOT / "harbor").is_dir(), "the Harbor tasks are held back from the public repository")
    def test_the_harbor_controls_get_what_their_readme_says(self):
        # Real files: the control proof from ArkLib passes, so does the hole set by choice (whether
        # a hole is a closed form is a reviewer's question here), the other statement does not.
        controls = ROOT / "harbor" / "controls"
        control = (controls / "Control.lean").read_text()
        expected = {"ok.lean": "", "choice.lean": "", "weak.lean": "STATEMENT_MISMATCH"}
        for name, reason in expected.items():
            for isolated in (True, False):
                with self.subTest(name=name, isolated=isolated):
                    ok, why, _, code = check.text_check("Control", (controls / "solutions" / name).read_text(), control, ["C"], isolated)
                    self.assertEqual((ok, code), (not reason, reason), why)
        ok, why, _, code = check.text_check("Control", control, control, ["C"], True)
        self.assertEqual(code, "AXIOM_NOT_PERMITTED", why)

    def test_a_lemma_file_needs_no_statement(self):
        ok, why, _, _ = check.text_check("LEMMA", "theorem t : 1 + 1 = 2 := rfl\n", None, [], False)
        self.assertTrue(ok, why)


class StepTests(unittest.TestCase):
    """The steps around Lean: siblings, the tamper scan, the copy of the build outputs, the reader."""

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())

    def test_the_reader_imports_only_lean_and_loads_no_extensions(self):
        imports = [line for line in check.INSPECT.splitlines() if line.startswith("import")]
        self.assertEqual(imports, ["import Lean"])
        self.assertIn("(loadExts := false)", check.INSPECT)
        self.assertIn("addDeclCore", check.INSPECT)

    def test_siblings_take_only_free_module_names(self):
        pkg = self.dir / "pkg"
        trusted = self.dir / "lib"
        (trusted / "Mathlib").mkdir(parents=True)
        (trusted / "Taken.olean").write_text("")
        pkg.mkdir()
        (pkg / "lakefile.toml").write_text('name = "pkg"\n')
        tc = {"paths": [trusted], "prefix": self.dir / "toolchain"}
        siblings = [{"name": n, "source": "-- x"} for n in
                    ("Helper.lean", "Solution.lean", "Inspect.lean", "Mathlib.lean", "Taken.lean", "bad name.lean", "Helper.lean")]
        with mock.patch.object(check, "PKG", pkg):
            placed, refused = check.place_siblings(siblings, tc)
        self.assertEqual(placed, ["Helper"])
        self.assertEqual(len(refused), 6)
        self.assertIn('[[lean_lib]]\nname = "Helper"', (pkg / "lakefile.toml").read_text())

    def test_the_scan_finds_what_changed_during_the_build(self):
        toolchain, lib, own, pkg = (self.dir / n for n in ("toolchain", "lib", "own", "pkg"))
        for d in (toolchain / "bin", lib / "Dep", own, pkg / "challenges"):
            d.mkdir(parents=True)
        for f in (toolchain / "bin" / "lean", lib / "Dep" / "A.olean", own / "MCAChallenge.olean", pkg / "lakefile.toml"):
            f.write_text("before")
        tc = {"prefix": toolchain, "paths": [lib.resolve(), own.resolve()], "own": own.resolve()}
        time.sleep(0.05)
        since = time.time_ns()
        time.sleep(0.05)
        with mock.patch.object(check, "PKG", pkg):
            (own / "Solution.olean").write_text("built")
            (own / "Solution.ilean.hash").write_text("built")
            self.assertEqual(check.scan(tc, since, ["Solution"]), [])
            (lib / "Dep" / "B.olean").write_text("planted")
            os.chmod(lib / "Dep" / "A.olean", 0o600)
            (own / "MCAChallenge.olean").write_text("replaced")
            (own / "Other.olean").write_text("planted")
            found = check.scan(tc, since, ["Solution"])
        names = sorted(Path(line.split(": ", 1)[1]).name for line in found)
        self.assertEqual(names, ["A.olean", "B.olean", "Dep", "MCAChallenge.olean", "Other.olean"])

    def coarse_package(self):
        """A package and pinned files for build() and scan(); the build itself is not run."""
        toolchain, lib, pkg = (self.dir / n for n in ("toolchain", "lib", "pkg"))
        for d in (toolchain / "bin", lib, pkg / "challenges"):
            d.mkdir(parents=True)
        (pkg / "lakefile.toml").write_text('name = "pkg"\n')
        return pkg, {"prefix": toolchain, "lake": toolchain / "bin" / "lake", "paths": [lib.resolve()],
                     "own": (pkg / ".lake" / "build" / "lib" / "lean").resolve()}

    def placed_then_built(self, pkg: Path, tc: dict, receipt: dict) -> int | None:
        """What main() does for a job with a sibling: place it (an append to lakefile.toml), then
        build, at the start of a clock tick so both writes fall in the same tick."""
        time.sleep((COARSE_TICK - time.time_ns() % COARSE_TICK) / 1e9 + 0.002)
        with mock.patch.object(check, "PKG", pkg), mock.patch.object(check.tempfile, "tempdir", str(self.dir)), \
                mock.patch.object(check, "run", return_value=(0, "")):
            check.place_siblings([{"name": "Helper.lean", "source": "-- helper"}], tc)
            (pkg / "Solution.lean").write_text("import Helper\n")
            return check.build(receipt, tc, ["Solution"], False, ["Solution", "Helper"])

    def test_the_checkers_own_writes_in_the_marks_clock_tick_are_not_changes(self):
        """A coarse file clock gave lakefile.toml, which the checker had just appended to, the very
        ctime of the mark taken after it, and the scan reported it as changed during the build."""
        pkg, tc = self.coarse_package()
        with coarse_clock():
            since = self.placed_then_built(pkg, tc, {"steps": {}})
            self.assertIsNotNone(since)
            with mock.patch.object(check, "PKG", pkg):
                self.assertEqual(check.scan(tc, since, ["Solution", "Helper"]), [])
            for name in ("lakefile.toml", "Helper.lean", "Solution.lean", "."):
                self.assertLess((pkg / name).lstat().st_ctime_ns, since, name)

    def test_a_change_at_or_after_the_mark_is_still_found(self):
        pkg, tc = self.coarse_package()
        with coarse_clock():
            since = self.placed_then_built(pkg, tc, {"steps": {}})
            (pkg / "lakefile.toml").write_text('name = "changed"\n')
            self.assertEqual((pkg / "lakefile.toml").lstat().st_ctime_ns, since)  # the mark's own tick
            with mock.patch.object(check, "PKG", pkg):
                self.assertEqual(check.scan(tc, since, ["Solution", "Helper"]),
                                 [f"changed during the build: {pkg / 'lakefile.toml'}"])
            time.sleep(COARSE_TICK / 1e9)
            (pkg / "lean-toolchain").write_text("planted\n")
            self.assertGreater((pkg / "lean-toolchain").lstat().st_ctime_ns, since)
            with mock.patch.object(check, "PKG", pkg):
                self.assertEqual(len(check.scan(tc, since, ["Solution", "Helper"])), 2)

    def test_a_clock_that_does_not_move_checks_nothing(self):
        pkg, tc = self.coarse_package()
        receipt = {"steps": {}}
        out = io.StringIO()
        with coarse_clock(frozen=True), mock.patch.object(check, "MARK_SECONDS", 0.05), contextlib.redirect_stdout(out):
            self.assertIsNone(self.placed_then_built(pkg, tc, receipt))
        self.assertEqual((receipt["verdict"], receipt["reason_code"]), ("INFRASTRUCTURE_FAILED", "CLOCK_STOPPED"))

    def test_only_regular_build_outputs_are_copied(self):
        src, dest = self.dir / "src", self.dir / "dest"
        src.mkdir()
        (src / "Solution.olean").write_bytes(b"olean")
        (src / "Solution.ilean").write_bytes(b"not read by Lean")
        (self.dir / "secret").write_text("x")
        (src / "Helper.olean").symlink_to(self.dir / "secret")
        self.assertEqual(check.copy_outputs(["Solution", "Helper"], src, dest), ["Solution"])
        self.assertEqual(sorted(p.name for p in dest.iterdir()), ["Solution.olean"])

    def test_a_pipe_among_the_build_outputs_does_not_block_the_copy(self):
        """The build user can leave a named pipe where an output goes; nobody writes to it after the
        build's processes are stopped, so an open that waits for a writer would wait for ever."""
        src, dest = self.dir / "src", self.dir / "dest"
        src.mkdir()
        (src / "Solution.olean").write_bytes(b"olean")
        os.mkfifo(src / "Solution.ir")
        os.mkfifo(src / "Helper.olean")
        result = []
        copy = threading.Thread(target=lambda: result.append(check.copy_outputs(["Solution", "Helper"], src, dest)),
                                daemon=True)
        started = time.monotonic()
        copy.start()
        copy.join(10)
        self.assertFalse(copy.is_alive(), "copy_outputs waited on a pipe")
        self.assertLess(time.monotonic() - started, 5)
        self.assertEqual(result, [["Solution"]])
        self.assertEqual(sorted(p.name for p in dest.iterdir()), ["Solution.olean"])

    def test_a_build_directory_that_is_a_link_is_not_read(self):
        real, dest = self.dir / "real", self.dir / "dest"
        real.mkdir()
        (real / "Solution.olean").write_bytes(b"olean")
        (self.dir / "src").symlink_to(real)
        self.assertEqual(check.copy_outputs(["Solution"], self.dir / "src", dest), [])
        self.assertEqual(list(dest.iterdir()), [])

    def test_build_outputs_past_the_limits_are_refused(self):
        src = self.dir / "src"
        src.mkdir()
        (src / "Solution.olean").write_bytes(b"x" * 8)
        (src / "Solution.ir").write_bytes(b"x" * 8)
        with mock.patch.object(check, "OUTPUT_FILE_MAX", 8), mock.patch.object(check, "OUTPUT_TOTAL_MAX", 100):
            self.assertEqual(check.copy_outputs(["Solution"], src, self.dir / "a"), ["Solution"])
        with mock.patch.object(check, "OUTPUT_FILE_MAX", 7), self.assertRaisesRegex(check.OutputError, "Solution.olean is over 7 bytes"):
            check.copy_outputs(["Solution"], src, self.dir / "b")
        with mock.patch.object(check, "OUTPUT_TOTAL_MAX", 15), self.assertRaisesRegex(check.OutputError, "over 15 bytes together"):
            check.copy_outputs(["Solution"], src, self.dir / "c")

    def test_outputs_past_the_limits_reject_the_file(self):
        receipt = {"steps": {"build": {"ok": True}}, "isolation": {}}
        out = io.StringIO()
        with mock.patch.object(check, "stop_all", return_value=True), mock.patch.object(check, "scan", return_value=[]), \
                mock.patch.object(check, "JOB_BASE", self.dir), \
                mock.patch.object(check, "copy_outputs", side_effect=check.OutputError("Solution.olean is over 7 bytes")), \
                contextlib.redirect_stdout(out):
            check.judge(receipt, {"own": self.dir / "own"}, 0, ["Solution"], (None, [], True))
        got = json.loads(out.getvalue().strip().splitlines()[-1])
        self.assertEqual((got["verdict"], got["reason_code"]), ("REJECTED", "BUILD_OUTPUT_TOO_LARGE"))
        self.assertEqual(got["steps"]["build"]["outputs"], "Solution.olean is over 7 bytes")

    def test_the_receipt_file_goes_only_into_a_closed_directory(self):
        line = json.dumps({"verdict": "CHECKED"})
        closed, open_ = self.dir / "closed", self.dir / "open"
        closed.mkdir(mode=0o700)
        open_.mkdir(mode=0o755)
        self.assertTrue(check.write_receipt(line, closed, os.getuid()))
        self.assertEqual((closed / "receipt.json").read_text(), line + "\n")
        self.assertEqual(sorted(p.name for p in closed.iterdir()), ["receipt.json"])
        self.assertFalse(check.write_receipt(line, open_, os.getuid()))
        self.assertFalse(check.write_receipt(line, closed, os.getuid() + 1))
        self.assertFalse(check.write_receipt(line, self.dir / "missing", os.getuid()))
        (self.dir / "link").symlink_to(closed)
        self.assertFalse(check.write_receipt(line, self.dir / "link", os.getuid()))

    def test_no_build_step_inherits_the_output(self):
        """Every command runs with its output in a file of its own: no code of the file can write
        to the checker's output, where the receipt is the last line."""
        seen = {}

        class Proc:
            pid = 0

            def __init__(self, args, **kw):
                seen.update(kw)

            def wait(self, timeout=None):
                return 0

        with mock.patch.object(check.subprocess, "Popen", Proc), mock.patch.object(check, "stop_all", return_value=True):
            check.run(["lake", "build"], 5, self.dir, {})
        self.assertNotIn(seen["stdout"], (None, sys.stdout, 1))
        self.assertEqual(seen["stderr"], check.subprocess.STDOUT)
        self.assertEqual(seen["stdin"], check.subprocess.DEVNULL)
        self.assertTrue(seen["start_new_session"])
        self.assertNotIn("close_fds", seen)  # the default, True: no other descriptor is inherited

    def test_the_users_and_their_ids_come_from_the_dockerfile_alone(self):
        dockerfile = (LEAN / "checker" / "Dockerfile").read_text()
        users = dict(re.findall(r"useradd -u (\d+) -g \d+ .*?(\w+)(?: \\|$)", dockerfile, re.M))
        self.assertEqual(set(users.values()), {check.BUILD_USER, check.CHECK_USER})
        ids = {name: uid for uid, name in users.items()}
        source = (LEAN / "checker" / "check.py").read_text()
        for uid in ids.values():
            self.assertNotIn(uid, source)
        doc = (ROOT.parents[1] / "docs" / "LEAN_CHECK.md").read_text()
        for name, uid in ids.items():
            self.assertIn(f"`{name}` (uid {uid})", doc)

    def test_root_without_the_build_users_checks_nothing(self):
        job = json.dumps({"source": T1, "siblings": []})
        (self.dir / "lean-toolchain").write_text("leanprover/lean4:v4.0.0\n")
        out = io.StringIO()
        with mock.patch.object(sys, "stdin", io.StringIO(job)), mock.patch.object(sys, "argv", ["check.py", "T1"]), \
                mock.patch.object(check, "PKG", self.dir), \
                mock.patch.object(check.os, "geteuid", return_value=0), mock.patch.object(check, "BUILD_UID", None), \
                mock.patch.object(check, "RECEIPT_DIR", self.dir / "absent"), \
                mock.patch.object(check, "run", side_effect=AssertionError("ran a command")), contextlib.redirect_stdout(out):
            check.main()
        receipt = json.loads(out.getvalue().strip().splitlines()[-1])
        self.assertEqual((receipt["verdict"], receipt["reason_code"]), ("INFRASTRUCTURE_FAILED", "BUILD_USERS_MISSING"))
        self.assertFalse(receipt["isolation"]["separate_users"])

    def test_only_the_files_own_sorry_warnings_count(self):
        """Lake replays the warnings of the dependencies it did not rebuild: ArkLib's two are not the file's."""
        theirs = ("⚠ [8/10] Replayed ArkLib.Data.Fin.Basic\n"
                  "warning: ArkLib/Data/Fin/Basic.lean:327:4: declaration uses 'sorry'\n"
                  "warning: ArkLib/Data/MvPolynomial/Interpolation.lean:250:14: declaration uses 'sorry'\n"
                  "warning: Mathlib/Solution.lean:1:8: declaration uses 'sorry'\n"
                  "warning: SolutionX.lean:1:8: declaration uses 'sorry'\n"
                  "info: Solution.lean:2:0: declaration uses 'sorry'\n")
        mine = ("warning: Solution.lean:3:8: declaration uses `sorry`\n"
                "warning: ./Helper.lean:1:8: declaration uses 'sorry'\n")
        self.assertEqual(check.sorry_warnings(theirs, ["Solution", "Helper"]), 0)
        self.assertEqual(check.sorry_warnings(theirs + mine, ["Solution", "Helper"]), 2)
        self.assertEqual(check.sorry_warnings(mine, ["Solution"]), 1)
        self.assertEqual(check.sorry_warnings(mine, []), 0)

    def test_the_axiom_walk_covers_every_file_shipped(self):
        """sorryAx is never permitted, and both readings walk every declaration of the file and of the
        files it ships, used or not."""
        self.assertNotIn("sorryAx", check.PERMITTED)
        self.assertIn("axiomsOf env (thm :: (declaredIn env mods).toList)", check.INSPECT)
        self.assertIn("axiomsOf env (declaredIn env mods).toList", check.INSPECT)
        self.assertIn("lemma env mods main", check.INSPECT)
        self.assertIn("(names holes) mods mine main", check.INSPECT)

    def test_a_missing_warning_never_makes_a_file_checked(self):
        """The warning count is a second signal: sorryAx in the walk rejects when no warning printed."""
        (self.dir / "lean-toolchain").write_text("leanprover/lean4:v4.34.0\n")
        tc = {"prefix": self.dir, "paths": [], "leanchecker": self.dir / "leanchecker"}
        for axioms, warnings, want in ((["propext", "sorryAx"], 0, ("REJECTED", "AXIOM_NOT_PERMITTED")),
                                       (["propext"], 1, ("REJECTED", "AXIOM_NOT_PERMITTED")),
                                       (["propext", "Classical.choice"], 0, ("CHECKED", "LEAN_KERNEL_VERIFIED"))):
            with mock.patch.object(check, "PKG", self.dir):
                receipt = check.new_receipt("LEMMA", "theorem x : True := trivial\n", [])
            receipt["steps"]["build"] = {"ok": True, "sorry_warnings": warnings}
            out = io.StringIO()
            with mock.patch.object(check, "run", return_value=(0, "")), \
                    mock.patch.object(check.os, "geteuid", return_value=1000), contextlib.redirect_stdout(out):
                check.verdict(receipt, tc, self.dir, ["Solution"],
                              {"axioms": axioms, "problems": [], "declarations": 1}, "", True)
            got = json.loads(out.getvalue().strip().splitlines()[-1])
            self.assertEqual((got["verdict"], got["reason_code"]), want, axioms)

    def receipt_for(self, job: str) -> dict:
        """The receipt main() writes for a job when the image has no build user: it stops before any build."""
        (self.dir / "lean-toolchain").write_text("leanprover/lean4:v4.0.0\n")
        out = io.StringIO()
        with mock.patch.object(sys, "stdin", io.StringIO(job)), mock.patch.object(sys, "argv", ["check.py", "LEMMA"]), \
                mock.patch.object(check, "PKG", self.dir), \
                mock.patch.object(check.os, "geteuid", return_value=0), mock.patch.object(check, "BUILD_UID", None), \
                mock.patch.object(check, "RECEIPT_DIR", self.dir / "absent"), contextlib.redirect_stdout(out):
            check.main()
        return json.loads(out.getvalue().strip().splitlines()[-1])

    def test_the_receipt_binds_every_file_of_the_job_by_its_sha256(self):
        def sha(text: str) -> str:
            return hashlib.sha256(text.encode()).hexdigest()
        siblings = [{"name": "Helper.lean", "source": "-- helper"}, {"name": "Lemmas.lean", "source": "-- lemmas"}]
        first = self.receipt_for(json.dumps({"source": T1, "siblings": siblings}))
        self.assertEqual(first["modules"], [{"name": "Solution.lean", "sha256": sha(T1)},
                                            {"name": "Helper.lean", "sha256": sha("-- helper")},
                                            {"name": "Lemmas.lean", "sha256": sha("-- lemmas")}])
        self.assertEqual(first["file_sha256"], sha(T1))
        changed = self.receipt_for(json.dumps({"source": T1, "siblings": [siblings[0], {**siblings[1], "source": "-- other"}]}))
        self.assertNotEqual(changed, first)
        self.assertEqual(changed["modules"][2], {"name": "Lemmas.lean", "sha256": sha("-- other")})
        self.assertEqual(changed["file_sha256"], first["file_sha256"])
        self.assertEqual(self.receipt_for(T1)["modules"], [{"name": "Solution.lean", "sha256": sha(T1)}])

    def test_a_job_with_siblings(self):
        job = json.dumps({"source": T1, "siblings": [{"name": "Helper.lean", "source": "-- helper"}, "junk"]})
        with mock.patch.object(sys, "stdin", io.StringIO(job)):
            self.assertEqual(check.read_job(), (T1, [{"name": "Helper.lean", "source": "-- helper"}]))
        with mock.patch.object(sys, "stdin", io.StringIO(T1)):
            self.assertEqual(check.read_job(), (T1, []))


class SelftestRunner(unittest.TestCase):
    def load_selftest(self):
        spec = importlib.util.spec_from_file_location("lean_selftest_run", LEAN / "checker" / "selftest" / "run.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_nonzero_container_exit_fails_even_with_valid_json_stdout(self):
        selftest = self.load_selftest()
        payload = json.dumps({"verdict": "CHECKED", "reason_code": "LEAN_KERNEL_VERIFIED"})
        failed = mock.Mock(returncode=137, stdout=payload + "\n", stderr="OOM killed")
        with mock.patch.object(selftest.subprocess, "run", return_value=failed):
            got, why = selftest.receipt("lean-checker:test", "Control", "-- src", Path("/tmp"), None)
        self.assertIsNone(got)
        self.assertIn("status 137", why)
        self.assertIn("OOM killed", why)

        ok_proc = mock.Mock(returncode=0, stdout=payload + "\n", stderr="")
        with mock.patch.object(selftest.subprocess, "run", return_value=ok_proc):
            got, why = selftest.receipt("lean-checker:test", "Control", "-- src", Path("/tmp"), None)
        self.assertEqual(got, {"verdict": "CHECKED", "reason_code": "LEAN_KERNEL_VERIFIED"})
        self.assertEqual(why, "")


if __name__ == "__main__":
    unittest.main()

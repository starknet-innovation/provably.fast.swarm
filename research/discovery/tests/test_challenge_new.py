"""`pvfast challenge new`: the folder it writes passes scripts/challenges.py for each of the four
verifier kinds, its stub's tests fail until the controls are written, a program's folder holds a
run command and two placeholder samples, it never overwrites a folder or accepts a name it cannot
use, and on Python 3.10 (no tomllib) it writes the folder and skips the check. Offline: it needs
only pvfast_lab and scripts/challenges.py."""
from __future__ import annotations

import ast
import datetime
import importlib
import importlib.util
import json
import re
import shlex
import subprocess
import sys
import tempfile
import tomllib
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from pvfast_lab import challenge_new, devex_cli  # noqa: E402

BRIEF_HEADINGS = ["Goal", "Rules now", "Start", "Read first", "Record an idea", "Submit",
                  "Post and review", "Conduct"]
# The controls each stub leaves to write (rfcs/0004-verifier-controls.md); reviewed has none, so
# its stub leaves three checks of the record instead.
PLACEHOLDERS = {"certified": 3, "measured": 5, "kernel-checked": 6, "reviewed": 3}
STUB = {"certified": "check.py", "measured": "score.py", "kernel-checked": "check.py"}


def stub(path: Path):
    """A written verifier stub, loaded as a module so a test can replace its check."""
    spec = importlib.util.spec_from_file_location(f"stub_{path.parent.parent.name}", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def call(module, *argv: str) -> tuple[int, dict]:
    """main() of a stub: its exit status and its last line, parsed."""
    with redirect_stdout(StringIO()) as out:
        code = module.main(["verifier", *argv])
    return code, json.loads(out.getvalue().strip().splitlines()[-1])


def validator():
    spec = importlib.util.spec_from_file_location("challenges_under_test", challenge_new.VALIDATOR)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ChallengeNewTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.parent = Path(self.temporary.name)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def new(self, *arguments: str, output: str = "json") -> tuple[int, str, str]:
        with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
            code = devex_cli.main(["challenge", "new", "--dir", str(self.parent), "--format", output,
                                   *arguments])
        return code, out.getvalue(), err.getvalue()

    def test_each_kind_writes_a_folder_the_validator_accepts(self) -> None:
        checker = validator()
        for kind in challenge_new.KINDS:
            with self.subTest(kind):
                code, out, _ = self.new(f"demo-{kind}", "--verifier", kind)
                report = json.loads(out)
                self.assertEqual((code, report["status"], report["check"]["status"]), (0, "OK", "PASS"))
                folder = self.parent / f"demo-{kind}"
                self.assertEqual(checker.load(folder / "challenge.toml")[1], [])
                written = sorted(path.relative_to(folder).as_posix() for path in folder.rglob("*")
                                 if path.is_file())
                self.assertEqual(written, sorted(report["files"]))
                data = tomllib.loads((folder / "challenge.toml").read_text())
                self.assertEqual((data["challenge"]["status"], data["verifier"][0]["kind"]),
                                 ("proposed", kind))
                self.assertEqual("held_out" in data, kind == "measured")

    def test_a_program_gets_a_run_command_and_two_placeholder_samples(self) -> None:
        # pvfast challenge demo runs the verifier on them; a reviewed verifier is people, so none.
        for kind in challenge_new.KINDS:
            with self.subTest(kind):
                self.new(f"samples-{kind}", "--verifier", kind)
                folder = self.parent / f"samples-{kind}"
                data = tomllib.loads((folder / "challenge.toml").read_text())
                if kind == "reviewed":
                    self.assertNotIn("run", data["verifier"][0])
                    self.assertNotIn("sample", data)
                    self.assertFalse((folder / "samples").exists())
                    continue
                self.assertEqual(shlex.split(data["verifier"][0]["run"]),
                                 ["python3", "-I", f"verifier/{STUB[kind]}", "{input}"])
                self.assertEqual([sample["expect"] for sample in data["sample"]], ["accepted", "refused"])
                for sample in data["sample"]:
                    self.assertEqual(set(sample), {"file", "expect"})
                    self.assertIn("TODO", (folder / sample["file"]).read_text())
                if kind == "certified":  # its placeholder is JSON, as check.py reads it
                    json.loads((folder / data["sample"][0]["file"]).read_text())

    def test_the_brief_has_a_title_and_the_eight_sections_every_brief_keeps(self) -> None:
        self.new("small-fri", "--title", "Fewer FRI queries")
        brief = (self.parent / "small-fri/brief.md").read_text()
        self.assertTrue(brief.startswith("# Fewer FRI queries\n"))
        self.assertEqual(re.findall(r"(?m)^## (.+)$", brief), BRIEF_HEADINGS)
        today = datetime.date.today()
        months = challenge_new.MONTHS
        self.assertIn(f"Rules v1, in force since {today.day} {months[today.month - 1]} {today.year}. "
                      "https://small-fri.provably.fast/rules", brief)

    def test_each_stub_fails_its_controls_and_passes_nothing(self) -> None:
        for kind in challenge_new.KINDS:
            with self.subTest(kind):
                self.new(f"stub-{kind}", "--verifier", kind)
                folder = self.parent / f"stub-{kind}"
                data = tomllib.loads((folder / "challenge.toml").read_text())
                command = shlex.split(data["verifier"][0]["tests"])
                self.assertEqual(command[0], "python3")
                done = subprocess.run([sys.executable, *command[1:]], cwd=folder, capture_output=True,
                                      text=True, timeout=120)
                self.assertNotEqual(done.returncode, 0)
                self.assertIn(f"FAILED (failures={PLACEHOLDERS[kind]})", done.stderr)
                if kind in STUB:  # the program itself answers every input with its own failure
                    (folder / "input.json").write_text("{}")
                    ran = subprocess.run([sys.executable, "-I", str(folder / "verifier" / STUB[kind]),
                                          str(folder / "input.json")],
                                         capture_output=True, text=True, timeout=60)
                    self.assertEqual(ran.returncode, 2)
                    last = json.loads(ran.stdout.strip().splitlines()[-1])
                    self.assertNotIn(last.get("verdict"), ("ACCEPTED", "REJECTED"))
                    self.assertNotEqual(last.get("valid"), True)

    def test_the_certified_check_tells_its_own_faults_from_the_inputs(self) -> None:
        # Exit 1 is the input's fault and counts against the participant; exit 2 is the check's.
        self.new("certified-paths", "--verifier", "certified")
        check = stub(self.parent / "certified-paths/verifier/check.py")
        good, bad = self.parent / "good.json", self.parent / "bad.json"
        good.write_text('{"items": []}')

        def outcome(path: Path, written=None) -> tuple[int, str | None]:
            with mock.patch.object(check, "check", written or check.check):
                code, line = call(check, str(path))
            return code, line.get("reason")

        def raising(error: BaseException):
            def written(candidate: object) -> dict:
                raise error
            return written

        accept = lambda candidate: {"valid": True}  # noqa: E731
        self.assertEqual(outcome(good), (2, "CHECK_NOT_WRITTEN"))
        self.assertEqual(outcome(good, accept), (0, None))
        self.assertEqual(outcome(good, lambda candidate: {"valid": False, "reason": "ITEM_3"}), (1, "ITEM_3"))
        # Any fault of check() on a good input is the check's own.
        for error in (KeyError("items"), ZeroDivisionError("count"), RecursionError("deep"), MemoryError()):
            with self.subTest(type(error).__name__):
                self.assertEqual(outcome(good, raising(error)), (2, "CHECK_RAISED"))
        self.assertEqual(outcome(good, lambda candidate: ["a", "list"]), (2, "REPORT_INVALID"))
        for bad_report in ({}, {"valid": 1}, {"valid": "true"}, {"valid": None}):
            with self.subTest(bad_report=bad_report):
                self.assertEqual(outcome(good, lambda candidate, r=bad_report: r), (2, "REPORT_INVALID"))
        self.assertEqual(outcome(good, lambda candidate: {"valid": True, "score": float("nan")}), (2, "CHECK_RAISED"))
        self.assertEqual(outcome(good, lambda candidate: {"valid": True, "set": {1}}), (2, "CHECK_RAISED"))
        # Input that is not JSON, not UTF-8 or too large is the input's fault.
        for data in (b"{", b"\xff\xfe", b""):
            with self.subTest(data):
                bad.write_bytes(data)
                self.assertEqual(outcome(bad, accept), (1, "INPUT_MALFORMED"))
        with mock.patch.object(check, "MAX_BYTES", 5):
            bad.write_bytes(b"[1,2,3]")
            self.assertEqual(outcome(bad, accept), (1, "INPUT_TOO_LARGE"))
            bad.write_bytes(b"[1,2]")
            self.assertEqual(outcome(bad, accept), (0, None))
        self.assertGreater(check.MAX_BYTES, 0)
        # A file it cannot read, or nesting too deep for the parser, is the check's own failure.
        self.assertEqual(outcome(self.parent / "missing.json", accept), (2, "INPUT_UNREADABLE"))
        self.assertEqual(outcome(self.parent, accept), (2, "INPUT_UNREADABLE"))
        with mock.patch("builtins.open", side_effect=PermissionError("denied")):
            self.assertEqual(outcome(good, accept), (2, "INPUT_UNREADABLE"))
        bad.write_text("[" * 200_000 + "]" * 200_000)
        self.assertEqual(outcome(bad, accept), (2, "INPUT_UNPARSED"))

    def test_the_kernel_and_measured_programs_count_their_own_faults_as_theirs(self) -> None:
        for kind, name, function, ours in (("kernel-checked", "check.py", "check", "CHECKER_FAILED"),
                                           ("measured", "score.py", "score", "INFRASTRUCTURE_FAILED")):
            with self.subTest(kind):
                self.new(f"paths-{kind}", "--verifier", kind)
                program = stub(self.parent / f"paths-{kind}/verifier/{name}")

                def outcome(written) -> tuple[int, str]:
                    with mock.patch.object(program, function, written):
                        code, line = call(program, "input")
                    return code, line["verdict"]

                def raising(path: str) -> dict:
                    raise KeyError("toolchain")

                self.assertEqual(outcome(getattr(program, function)), (2, ours))
                self.assertEqual(outcome(raising), (2, ours))
                self.assertEqual(outcome(lambda path: {"verdict": "ACCEPTED"}), (0, "ACCEPTED"))
                self.assertEqual(outcome(lambda path: {"verdict": "REJECTED"}), (1, "REJECTED"))
                self.assertEqual(outcome(lambda path: {"verdict": "MAYBE"}), (2, ours))
                self.assertEqual(outcome(lambda path: "ACCEPTED"), (2, ours))
                self.assertEqual(outcome(lambda path: {"verdict": "ACCEPTED", "score": float("nan")}), (2, ours))
                sample_file = self.parent / f"hash-{kind}.txt"
                sample_file.write_bytes(b"hello\n")
                self.assertEqual(
                    program.sha256_file(sample_file),
                    "5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03",
                )

    def test_reviewed_next_steps_and_tests_comment_stay_accurate(self) -> None:
        _, out, _ = self.new("peer-reviewed", "--verifier", "reviewed")
        report = json.loads(out)
        joined = " ".join(report["next_steps"])
        self.assertNotIn("A control is an input", joined)
        self.assertIn("test_reviews.py", joined)
        toml_text = (self.parent / "peer-reviewed/challenge.toml").read_text()
        self.assertIn("Drop -I -S", toml_text)
        self.assertIn("--allow-any-command", toml_text)

    def test_template_controls_run_helper_reports_diagnostics_on_bad_stdout(self) -> None:
        for kind, script in (("certified", "check.py"), ("measured", "score.py"), ("kernel-checked", "check.py")):
            with self.subTest(kind):
                self.new(f"diag-{kind}", "--verifier", kind)
                folder = self.parent / f"diag-{kind}"
                (folder / "verifier" / script).write_text(
                    "import sys; print('not json'); print('boom', file=sys.stderr); sys.exit(3)\n"
                )
                controls = stub(folder / "verifier/tests/test_controls.py")
                with self.assertRaises(AssertionError) as caught:
                    controls.run("missing.input")
                message = str(caught.exception)
                self.assertIn("returncode=3", message)
                self.assertIn("not json", message)
                self.assertIn("boom", message)

    def test_an_existing_folder_is_never_overwritten(self) -> None:
        taken = self.parent / "taken"
        taken.mkdir()
        (taken / "brief.md").write_text("mine\n")
        (self.parent / "a-file").write_text("also mine\n")
        for name in ("taken", "a-file"):
            with self.subTest(name):
                code, out, _ = self.new(name)
                self.assertEqual((code, json.loads(out)["reason_code"]), (2, "CHALLENGE_EXISTS"))
        self.assertEqual([path.name for path in taken.iterdir()], ["brief.md"])
        self.assertEqual((taken / "brief.md").read_text(), "mine\n")
        self.assertEqual((self.parent / "a-file").read_text(), "also mine\n")

    def test_bad_names_are_refused_and_nothing_is_written(self) -> None:
        for name in ("", "ab", "x" * 41, "Small-Fri", "small_fri", "1fri", "-fri", "fri-", "small--fri",
                     "../escape", "a/b", "small fri", "fri.provably.fast", "frí"):
            with self.subTest(name):
                code, out, _ = self.new("--", name)  # "--": a name that starts with "-" is a name
                self.assertEqual((code, json.loads(out)["reason_code"]), (2, "CHALLENGE_NAME_INVALID"))
        self.assertEqual(list(self.parent.iterdir()), [])
        self.assertEqual(self.new("abc")[0], 0)
        self.assertEqual(self.new("a" * 40)[0], 0)

    def test_bad_titles_and_a_missing_folder_are_refused(self) -> None:
        # The last one is 69 characters and 129 UTF-16 units, which is how the sites count it.
        for title in ("", "two\nlines", "x" * 121, "Optimize " + "\U0001F680" * 60):
            with self.subTest(title):
                code, out, _ = self.new("small-fri", "--title", title)
                self.assertEqual((code, json.loads(out)["reason_code"]), (2, "CHALLENGE_TITLE_INVALID"))
        with redirect_stdout(StringIO()) as out:
            code = devex_cli.main(["challenge", "new", "small-fri", "--dir", str(self.parent / "nowhere"),
                                   "--format", "json"])
        self.assertEqual((code, json.loads(out.getvalue())["reason_code"]), (2, "CHALLENGE_FOLDER_MISSING"))
        self.assertEqual(list(self.parent.iterdir()), [])

    def test_a_title_is_written_as_typed(self) -> None:
        title = 'Smäller "proofs" \\ @NAME@ for everyone'
        self.assertEqual(self.new("small-fri", "--title", title)[0], 0)
        folder = self.parent / "small-fri"
        self.assertEqual(tomllib.loads((folder / "challenge.toml").read_text())["challenge"]["title"], title)
        self.assertEqual((folder / "brief.md").read_text().splitlines()[0], f"# {title}")

    def test_without_tomllib_the_folder_is_written_and_the_check_skipped(self) -> None:
        # Python 3.10, which the client on PyPI supports, has no tomllib. Simulated here: an import
        # of a module that sys.modules maps to None fails as it would there.
        with mock.patch.dict(sys.modules, {"tomllib": None}):
            importlib.reload(challenge_new)  # the module itself never needs tomllib
            code, out, _ = self.new("old-python", "--verifier", "measured")
            human = self.new("old-python-text", output="human")
        importlib.reload(challenge_new)
        report = json.loads(out)
        self.assertEqual((code, report["status"]), (0, "OK"))
        self.assertEqual((report["check"]["status"], report["check"]["reason"]),
                         ("SKIPPED", "PYTHON_3_11_NEEDED"))
        self.assertIn("python3 scripts/challenges.py validate", report["check"]["command"])
        # The folder is one argument even when its path has a space in it.
        spaced = challenge_new.validate(Path("/tmp/challenge drafts/small-fri"))["command"]
        self.assertEqual(shlex.split(spaced)[-1], str(Path("/tmp/challenge drafts/small-fri").resolve()))
        self.assertEqual(human[0], 0)
        self.assertIn("check: skipped, checking challenge.toml needs Python 3.11 or newer", human[1])
        self.assertEqual(validator().load(self.parent / "old-python/challenge.toml")[1], [])

    def test_the_module_and_its_stubs_parse_as_python_3_10(self) -> None:
        sources = [Path(challenge_new.__file__)] + sorted(challenge_new.TEMPLATES.rglob("*.py"))
        self.assertGreater(len(sources), 8)
        for path in sources:
            with self.subTest(path.name):
                ast.parse(path.read_text(), filename=str(path), feature_version=(3, 10))

    def test_help_is_in_plain_words(self) -> None:
        with redirect_stdout(StringIO()) as out, self.assertRaises(SystemExit):
            devex_cli.parser().parse_args(["challenge", "new", "--help"])
        text = " ".join(out.getvalue().split())
        for words in ("no network, no account", "an existing folder is never overwritten",
                      "certified", "measured", "kernel-checked", "reviewed",
                      "./pvfast challenge new small-fri --verifier certified --dir research"):
            self.assertIn(words, text)
        self.assertIn("challenge new writes the folder of a new challenge", devex_cli.COMMAND_GROUPS)


if __name__ == "__main__":
    unittest.main()

"""`pvfast challenge demo`: the example challenge in fixtures/small-primes demos green; a folder
`challenge new` just wrote demos as not ready, for each of the four kinds, and names what to write
first; exit 2 is the verifier's own fault and never a refusal, and a refusal is never a fault; a
receipt must be strict JSON and agree with the exit status; a sample outside the folder is refused
before anything runs, also when the tests move it; commands get no secrets from the environment,
stop at the time and output limits, leave no process running, and run only as python3 unless
allowed; only a verifier that decides the record gives a record line; on Python 3.10 (no tomllib)
it says it needs 3.11. Offline: it needs only pvfast_lab and scripts/challenges.py."""
from __future__ import annotations

import ast
import json
import os
import select
import shutil
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from pvfast_lab import challenge_demo, challenge_new, devex_cli  # noqa: E402

FIXTURE = ROOT / "tests" / "fixtures" / "small-primes"
FIRST_LINE = "challenge demo runs this folder's verifier on your machine, as you: "
RUN_LINE = 'run = "python3 -I verifier/check.py {input}"\n'
TESTS_LINE = 'tests = "python3 -I -S -m unittest discover -s verifier/tests -t verifier"\n'
# A stand-in verifier whose sample says what it does: sleep, start a child that outlives it, print
# lines or its environment, then exit with a given status.
ANSWER = """import json, os, subprocess, sys, time
case = json.load(open(sys.argv[1]))
if "child" in case:
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"])
    open(case["child"], "w").write(str(child.pid))
if "print_bytes" in case:
    sys.stdout.write("x" * case["print_bytes"] + "\\n")
    sys.stdout.flush()
time.sleep(case.get("sleep", 0))
if case.get("environment"):
    print(json.dumps({"verdict": "ACCEPTED", "names": sorted(os.environ),
                      "values": sorted(os.environ.values())}))
for line in case.get("lines", []):
    print(line)
sys.stdout.flush()
if case.get("signal"):
    os.kill(os.getpid(), 9)
sys.exit(case.get("exit", 0))
"""
REPORT_KEYS = {"schema", "status", "folder", "interpreter", "timeout_seconds", "environment", "steps",
               "failed", "first_to_write", "verified_by", "record", "next_steps"}
STEP_KEYS = {
    "check": {"step", "status", "verifier", "kind", "fix", "problems", "detail"},
    "prose": {"step", "status", "verifier", "kind", "fix", "problems", "detail"},
    "tests": {"step", "status", "verifier", "kind", "command", "exit_status", "seconds", "stopped",
              "output_tail", "failure", "fix", "detail"},
    "sample": {"step", "status", "verifier", "kind", "command", "file", "expect", "outcome", "exit_status",
               "seconds", "stopped", "receipt", "output_tail", "fix", "detail"},
}


def alive(pid: int) -> bool:
    """Whether a process still runs. A killed process whose parent has ended stays a zombie until
    init reaps it, which a container's init may never do: on Linux a zombie counts as stopped."""
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    stat = Path(f"/proc/{pid}/stat")
    try:
        return stat.read_text().rsplit(")", 1)[1].split()[0] != "Z"
    except (OSError, IndexError):
        return True


def stops(pid: int) -> bool:
    """Whether the process stops within five seconds. If it does not, it is killed here."""
    for _ in range(100):
        if not alive(pid):
            return True
        time.sleep(0.05)
    os.kill(pid, 9)
    return False


class ChallengeDemoTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.parent = Path(self.temporary.name)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def example(self) -> Path:
        """A copy of the example challenge: ignore any caches already present in the source."""
        return Path(shutil.copytree(FIXTURE, self.parent / "small-primes",
                                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc")))

    def demo(self, folder: Path, *arguments: str, output: str = "json") -> tuple[int, str, str]:
        with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
            code = devex_cli.main(["challenge", "demo", str(folder), "--format", output, *arguments])
        return code, out.getvalue(), err.getvalue()

    def report(self, folder: Path, *arguments: str) -> tuple[int, dict]:
        code, out, _ = self.demo(folder, *arguments)
        return code, json.loads(out)

    def answering(self, cases: dict[str, dict], tests: str | None = None) -> Path:
        """The example challenge with ANSWER as its verifier and one sample per case, named
        CASE.json, whose expect is the case's."""
        folder = self.example()
        (folder / "verifier/answer.py").write_text(ANSWER)
        text = (folder / "challenge.toml").read_text()
        text = text[:text.index("[[sample]]")].replace(RUN_LINE, 'run = "python3 -I verifier/answer.py {input}"\n')
        if tests is not None:
            text = text.replace(TESTS_LINE, f"tests = {json.dumps(tests)}\n")
        for name, case in cases.items():
            (folder / "samples" / f"{name}.json").write_text(json.dumps(case))
            text += f'\n[[sample]]\nfile = "samples/{name}.json"\nexpect = "{case["expect"]}"\n'
        (folder / "challenge.toml").write_text(text)
        return folder

    def steps(self, report: dict) -> dict[str, dict]:
        return {step["file"]: step for step in report["steps"] if step["step"] == "sample" and step["file"]}

    def test_the_example_challenge_demos_green(self) -> None:
        folder = self.example()
        code, report = self.report(folder)
        self.assertEqual((code, report["status"], report["failed"], report["first_to_write"]),
                         (0, "READY", 0, None))
        self.assertEqual([(step["step"], step["status"]) for step in report["steps"]],
                         [("check", "PASS"), ("prose", "PASS"), ("tests", "PASS"),
                          ("sample", "PASS"), ("sample", "PASS")])
        self.assertEqual(list(folder.rglob("__pycache__")), [])
        samples = self.steps(report)
        self.assertEqual((samples["samples/accepted.json"]["outcome"], samples["samples/refused.json"]["outcome"]),
                         ("accepted", "refused"))
        self.assertEqual(report["record"], [{"verifier": 1, "kind": "certified", "file": "samples/accepted.json",
                                             "fields": {"count": 5, "valid": True},
                                             "receipt": {"count": 5, "valid": True}}])
        # The JSON keeps one shape: every key on every run, null where a step has no value.
        self.assertEqual(set(report), REPORT_KEYS)
        for step in report["steps"]:
            self.assertEqual(set(step), STEP_KEYS[step["step"]], step["step"])
        self.assertEqual(report["schema"], "provably.fast/challenge-demo/v1")
        code, out, err = self.demo(folder, output="human")
        self.assertEqual((code, err), (0, ""))
        self.assertTrue(out.startswith(FIRST_LINE + str(folder.resolve()) + "\n"), out)
        for words in ("challenge demo: READY", "refused, as challenge.toml expects (exit status 1, NOT_PRIME)",
                      "its verdict and score fields are count 5, valid true",
                      "brief and rules readiness",
                      "Open a Challenge proposal issue"):
            self.assertIn(words, " ".join(out.split()))
        # The path to challenge.toml itself names the same folder.
        self.assertEqual(self.report(folder / "challenge.toml")[1]["folder"], str(folder.resolve()))

    def test_a_fresh_scaffold_of_each_kind_is_not_ready_and_names_what_to_write_first(self) -> None:
        for kind in challenge_new.KINDS:
            with self.subTest(kind):
                with redirect_stdout(StringIO()):
                    devex_cli.main(["challenge", "new", f"fresh-{kind}", "--verifier", kind,
                                    "--dir", str(self.parent), "--format", "json"])
                folder = self.parent / f"fresh-{kind}"
                code, report = self.report(folder)
                self.assertEqual((code, report["status"]), (1, "NOT_READY"))
                statuses = [(step["step"], step["status"]) for step in report["steps"]]
                self.assertEqual(statuses[:3], [("check", "PASS"), ("prose", "FAIL"), ("tests", "FAIL")])
                self.assertEqual(report["steps"][2]["failure"]["message"].split(":")[0][:5], "Write")
                samples = report["steps"][3:]
                if kind == "reviewed":
                    self.assertEqual([step["status"] for step in samples], ["SKIPPED"])
                    self.assertIn("people review each result", samples[0]["detail"])
                    self.assertIn("in the tests of verifier 1: Write it:", report["first_to_write"])
                else:
                    # The stub answers every input with its own failure: never a refusal.
                    self.assertEqual([(step["status"], step["outcome"], step["exit_status"]) for step in samples],
                                     [("FAIL", "verifier_fault", 2)] * 2)
                    for step in samples:
                        self.assertIn("That is the verifier's fault, not a refusal", step["detail"])
                    self.assertTrue(report["first_to_write"].startswith("the verifier, run by `python3 -I verifier/"),
                                    report["first_to_write"])
                    self.assertIn("_NOT_WRITTEN", report["first_to_write"])
                code, _, err = self.demo(folder, output="human")
                text = " ".join(err.split())
                self.assertEqual(code, 1)
                for words in ("challenge demo: NOT_READY", "not ready to propose",
                              "A folder that challenge new just wrote stops here by design", "1. Write first:"):
                    self.assertIn(words, text)
                self.assertNotIn("READY 0", text)

    def test_the_exit_status_contract_tells_a_fault_from_a_refusal(self) -> None:
        cases = {
            "fault-on-a-refusal": {"expect": "refused", "exit": 2,
                                   "lines": ['{"valid": false, "reason": "CHECK_RAISED"}']},
            "refused-not-accepted": {"expect": "accepted", "exit": 1, "lines": ['{"valid": false}']},
            "accepted-not-refused": {"expect": "refused", "exit": 0, "lines": ['{"valid": true}']},
            "status-three": {"expect": "refused", "exit": 3, "lines": ['{"valid": false}']},
            "killed": {"expect": "accepted", "signal": True},
            "no-receipt": {"expect": "accepted", "exit": 0, "lines": ["done"]},
            "refusal-with-no-receipt": {"expect": "refused", "exit": 1, "lines": ["done"]},
            "a-real-refusal": {"expect": "refused", "exit": 1, "lines": ['{"reason_code": "CHECK_FAILED"}']},
            "fault-on-an-accepted": {"expect": "accepted", "exit": 2, "lines": ['{"verdict": "CHECKER_FAILED"}']},
            # The receipt's own verdict must agree with the exit status.
            "says-refused-exits-0": {"expect": "accepted", "exit": 0, "lines": ['{"valid": false}']},
            "says-accepted-exits-1": {"expect": "refused", "exit": 1, "lines": ['{"verdict": "ACCEPTED"}']},
            "other-verdict-exits-0": {"expect": "accepted", "exit": 0, "lines": ['{"verdict": "INFRASTRUCTURE_FAILED"}']},
            # Strict JSON only, so the report stays valid JSON.
            "not-a-number": {"expect": "accepted", "exit": 0, "lines": ['{"valid": true, "score": NaN}']},
            "too-large": {"expect": "accepted", "exit": 0, "lines": ['{"valid": true, "score": 1e400}']},
            # A receipt longer than the tail of output the report shows is still read whole.
            "long-receipt": {"expect": "accepted", "exit": 0,
                             "lines": ["a line before", json.dumps({"valid": True, "pad": "x" * 300_000}), ""]},
        }
        code, report = self.report(self.answering(cases))
        self.assertEqual((code, report["status"]), (1, "NOT_READY"))
        steps = {path.removeprefix("samples/").removesuffix(".json"): step
                 for path, step in self.steps(report).items()}
        outcomes = {name: (step["status"], step["outcome"]) for name, step in steps.items()}
        self.assertEqual(outcomes, {
            "fault-on-a-refusal": ("FAIL", "verifier_fault"), "refused-not-accepted": ("FAIL", "refused"),
            "accepted-not-refused": ("FAIL", "accepted"), "status-three": ("FAIL", "verifier_fault"),
            "killed": ("FAIL", "verifier_fault"), "no-receipt": ("FAIL", "verifier_fault"),
            "refusal-with-no-receipt": ("FAIL", "verifier_fault"),
            "a-real-refusal": ("PASS", "refused"), "fault-on-an-accepted": ("FAIL", "verifier_fault"),
            "says-refused-exits-0": ("FAIL", "verifier_fault"), "says-accepted-exits-1": ("FAIL", "verifier_fault"),
            "other-verdict-exits-0": ("FAIL", "verifier_fault"), "not-a-number": ("FAIL", "verifier_fault"),
            "too-large": ("FAIL", "verifier_fault"), "long-receipt": ("PASS", "accepted")})
        fault = steps["fault-on-a-refusal"]["detail"]
        self.assertIn("it failed on its own (exit status 2: CHECK_RAISED)", fault)
        self.assertIn("That is the verifier's fault, not a refusal; challenge.toml expects refused", fault)
        self.assertNotIn("refused (", fault)
        refusal = steps["refused-not-accepted"]["detail"]
        self.assertEqual(refusal, "refused (exit status 1), but challenge.toml expects accepted")
        self.assertIn("which the contract does not have", steps["status-three"]["detail"])
        self.assertLess(steps["killed"]["exit_status"], 0)
        for name in ("no-receipt", "not-a-number", "too-large"):
            self.assertIn("it exited with status 0, but its last line of output is not one strict JSON object, so "
                          "there is no receipt. That is the verifier's fault", steps[name]["detail"])
        self.assertIn("its exit status 0 means accepted, but its receipt says valid false; the two must agree. "
                      "That is the verifier's fault, not a refusal", steps["says-refused-exits-0"]["detail"])
        self.assertIn('its exit status 1 means refused, but its receipt says verdict "ACCEPTED"',
                      steps["says-accepted-exits-1"]["detail"])
        self.assertEqual(len(steps["long-receipt"]["receipt"]["pad"]), 300_000)
        self.assertEqual(steps["a-real-refusal"]["detail"], "refused, as challenge.toml expects (exit status 1, CHECK_FAILED)")
        # A fault comes first among the things to write, before the tests or a wrong verdict.
        self.assertTrue(report["first_to_write"].startswith("the verifier, run by"), report["first_to_write"])
        self.assertEqual([row["file"] for row in report["record"]], ["samples/long-receipt.json"])
        json.dumps(report, allow_nan=False)  # strict JSON throughout

    def test_a_sample_outside_the_folder_is_refused_and_nothing_runs(self) -> None:
        outside = self.parent / "outside.json"
        outside.write_text('{"primes": [2]}')
        for name in ("../outside.json", str(outside), "samples/link.json"):
            with self.subTest(name):
                folder = self.example()
                (folder / "samples/link.json").symlink_to(outside)
                marker = folder / "ran"
                (folder / "verifier/mark.py").write_text(f"open({str(marker)!r}, 'w').write('ran')\n")
                text = (folder / "challenge.toml").read_text()
                (folder / "challenge.toml").write_text(
                    text.replace("samples/accepted.json", name).replace(RUN_LINE, 'run = "python3 -I verifier/mark.py {input}"\n')
                    .replace(TESTS_LINE, 'tests = "python3 -I verifier/mark.py"\n'))
                code, report = self.report(folder)
                self.assertEqual((code, report["status"]), (1, "NOT_READY"))
                self.assertEqual([(step["step"], step["status"]) for step in report["steps"]],
                                 [("check", "FAIL"), ("prose", "SKIPPED"), ("tests", "SKIPPED"), ("sample", "SKIPPED")])
                self.assertTrue(any("[[sample]] 1 file" in problem for problem in report["steps"][0]["problems"]))
                self.assertTrue(report["first_to_write"].startswith("challenge.toml: [[sample]] 1 file"))
                self.assertFalse(marker.exists())
                shutil.rmtree(folder)

    def test_commands_get_no_secrets_from_the_environment(self) -> None:
        secret = "not-a-real-token-but-a-test-value-7f3a"
        folder = self.answering({"environment": {"expect": "accepted", "environment": True}},
                                tests="python3 -I verifier/answer.py samples/environment.json")
        with mock.patch.dict(os.environ, {
            "PVFAST_DEMO_TEST_TOKEN": secret, "AWS_SECRET_ACCESS_KEY": secret,
            "VIRTUAL_ENV": "/tmp/venv", "CARGO_HOME": "/tmp/cargo",
            "RUSTUP_HOME": "/tmp/rustup", "ELAN_HOME": "/tmp/elan",
        }):
            code, report = self.report(folder)
        receipt = self.steps(report)["samples/environment.json"]["receipt"]
        # macOS adds its text encoding to every process as it starts; demo sets PYTHONDONTWRITEBYTECODE.
        names = set(receipt["names"]) - {"__CF_USER_TEXT_ENCODING"}
        self.assertLessEqual(names, set(challenge_demo.KEPT_VARIABLES) | {"PYTHONDONTWRITEBYTECODE"})
        self.assertIn("PYTHONDONTWRITEBYTECODE", names)
        for tool_home in ("VIRTUAL_ENV", "CARGO_HOME", "RUSTUP_HOME", "ELAN_HOME"):
            self.assertIn(tool_home, names)
        self.assertNotIn(secret, receipt["values"])
        self.assertEqual(report["environment"], sorted(names))
        # The tests command gets the same, and the report holds no secret anywhere.
        self.assertNotIn(secret, json.dumps(report))
        self.assertEqual(report["steps"][2]["status"], "PASS")
        self.assertIn("PATH", receipt["names"])
        self.assertEqual(code, 1)  # this case has no sample it must refuse

    def test_a_command_that_hangs_is_stopped_at_the_time_limit(self) -> None:
        folder = self.answering({"hangs": {"expect": "accepted", "sleep": 60, "child": "child.pid"}},
                                tests="python3 -I verifier/answer.py verifier/hang.json")
        (folder / "verifier/hang.json").write_text('{"sleep": 60}')
        started = time.monotonic()
        code, report = self.report(folder, "--timeout", "1")
        self.assertLess(time.monotonic() - started, 20)
        tests, sample = report["steps"][2], self.steps(report)["samples/hangs.json"]
        self.assertEqual((tests["status"], tests["stopped"], tests["exit_status"]), ("FAIL", "time", None))
        self.assertEqual((sample["status"], sample["outcome"], sample["stopped"]), ("FAIL", "verifier_fault", "time"))
        self.assertIn("it gave no answer within 1 s, so the demo stopped it. That is the verifier's fault, "
                      "not a refusal", sample["detail"])
        self.assertIn("--timeout 1", report["next_steps"][1])
        # The process the verifier started was stopped with it.
        self.assertTrue(stops(int((folder / "child.pid").read_text())), "the verifier's child outlived the time limit")
        self.assertEqual(code, 1)

    def test_a_process_left_running_by_a_command_that_ended_is_stopped(self) -> None:
        folder = self.answering({"leaves-a-child": {"expect": "accepted", "child": "child.pid",
                                                    "lines": ['{"valid": true}']}})
        _, report = self.report(folder)
        self.assertEqual(self.steps(report)["samples/leaves-a-child.json"]["status"], "PASS")
        self.assertTrue(stops(int((folder / "child.pid").read_text())), "the verifier's child outlived the demo")

    @unittest.skipUnless(hasattr(select, "kqueue"), "kqueue stands in for os.waitid on macOS only")
    def test_without_waitid_commands_still_end_stop_and_leave_nothing_running(self) -> None:
        # macOS before Python 3.13 has no os.waitid: the demo watches each command with kqueue.
        folder = self.answering({"leaves-a-child": {"expect": "accepted", "child": "child.pid", "lines": ['{"valid": true}']},
                                 "hangs": {"expect": "refused", "sleep": 60, "child": "hang.pid"}})
        waitid = getattr(os, "waitid", None)  # already absent on macOS before Python 3.13
        if waitid is not None:
            del os.waitid
        try:
            code, report = self.report(folder, "--timeout", "2")
        finally:
            if waitid is not None:
                os.waitid = waitid
        steps = self.steps(report)
        self.assertEqual((code, report["steps"][2]["status"]), (1, "PASS"))
        self.assertEqual((steps["samples/leaves-a-child.json"]["status"], steps["samples/hangs.json"]["stopped"]),
                         ("PASS", "time"))
        for name in ("child.pid", "hang.pid"):
            self.assertTrue(stops(int((folder / name).read_text())), f"{name}: a process outlived the demo")

    def test_a_command_that_prints_too_much_is_stopped(self) -> None:
        # One keeps running after it prints; one ends at once, between two looks at its output.
        folder = self.answering({"loud": {"expect": "accepted", "print_bytes": 5000, "sleep": 60},
                                 "loud-and-quick": {"expect": "accepted", "print_bytes": 5000,
                                                    "lines": ['{"valid": true}']}})
        with mock.patch.object(challenge_demo, "MAX_OUTPUT", 1000):
            _, report = self.report(folder)
        for name in ("loud", "loud-and-quick"):
            sample = self.steps(report)[f"samples/{name}.json"]
            self.assertEqual((sample["status"], sample["outcome"], sample["stopped"]),
                             ("FAIL", "verifier_fault", "output"), name)
            self.assertIn("printed more than", sample["detail"])

    def test_a_sample_the_tests_turn_into_a_link_outside_is_not_run(self) -> None:
        outside = self.parent / "outside.json"
        outside.write_text('{"valid": true}')
        folder = self.answering({"swapped": {"expect": "accepted", "lines": ['{"valid": true}']}},
                                tests="python3 -I verifier/swap.py")
        (folder / "verifier/swap.py").write_text(
            "import os\n"
            "os.remove('samples/swapped.json')\n"
            f"os.symlink({str(outside)!r}, 'samples/swapped.json')\n")
        _, report = self.report(folder)
        sample = self.steps(report)["samples/swapped.json"]
        self.assertEqual((sample["status"], sample["exit_status"]), ("FAIL", None))
        self.assertEqual(sample["detail"], "not run: samples/swapped.json is no longer a file inside this folder: "
                                           "it changed after challenge.toml was checked")

    def test_a_sample_mutated_by_tests_with_todo_or_oversized_bytes_fails(self) -> None:
        # Tests mutating a sample in place to inject TODO: after prose_step cannot smuggle READY.
        folder = self.answering({
            "good": {"expect": "accepted", "exit": 0, "lines": ['{"valid": true}']},
            "bad": {"expect": "refused", "exit": 1, "lines": ['{"valid": false, "reason": "BAD"}']},
        }, tests="python3 -I verifier/mutate.py")
        (folder / "verifier/mutate.py").write_text(
            "import json\n"
            "with open('samples/good.json', 'w') as fh:\n"
            "    json.dump({'expect': 'accepted', 'exit': 0, 'lines': ['{\"valid\": true}'], 'note': 'TODO: fill'}, fh)\n"
        )
        code, report = self.report(folder)
        self.assertEqual((code, report["status"]), (1, "NOT_READY"))
        sample = self.steps(report)["samples/good.json"]
        self.assertEqual(sample["status"], "FAIL")
        self.assertIn("TODO: placeholder", sample["detail"])
        # Tests bloating a sample past MAX_PROSE_BYTES causes sample_step to refuse before running it.
        (folder / "verifier/mutate.py").write_text(
            "with open('samples/good.json', 'wb') as fh:\n"
            "    fh.write(b'x' * (2 * 1024 * 1024 + 64))\n"
        )
        # Restore a small clean sample before demo starts so prose_step passes and tests mutate it.
        (folder / "samples/good.json").write_text('{"expect": "accepted", "exit": 0, "lines": ["{\\"valid\\": true}"]}')
        code, report = self.report(folder)
        self.assertEqual((code, report["status"]), (1, "NOT_READY"))
        sample = self.steps(report)["samples/good.json"]
        self.assertEqual((sample["status"], sample["exit_status"]), ("FAIL", None))
        self.assertIn("exceeds the", sample["detail"])

    def test_only_a_verifier_that_decides_the_record_gives_a_record_line(self) -> None:
        folder = self.example()
        text = (folder / "challenge.toml").read_text()
        reviewed = '[[verifier]]\nkind = "reviewed"\npath = "verifier"\n' + TESTS_LINE + "\n"
        text = text.replace('verified_by = ["certified"]', 'verified_by = ["reviewed"]')
        (folder / "challenge.toml").write_text(text.replace("[[sample]]", reviewed + "[[sample]]", 1))
        code, report = self.report(folder)
        self.assertEqual((code, report["status"], report["verified_by"], report["record"]),
                         (0, "READY", ["reviewed"], []))
        _, out, _ = self.demo(folder, output="human")
        self.assertIn("Record: [rules] verified_by names reviewed; no verifier of a kind it names accepted a "
                      "sample here, so the demo shows no record line.", " ".join(out.split()))

    def test_only_python3_commands_run_unless_allowed(self) -> None:
        folder = self.example()
        text = (folder / "challenge.toml").read_text()
        (folder / "challenge.toml").write_text(text.replace(TESTS_LINE, "tests = \"sh -c 'exit 0'\"\n"))
        code, report = self.report(folder)
        tests = report["steps"][2]
        self.assertEqual((code, tests["status"], tests["exit_status"]), (1, "FAIL", None))
        self.assertIn("it starts with 'sh', not python3, so the demo did not run it", tests["detail"])
        self.assertIn("--allow-any-command", report["first_to_write"])
        code, report = self.report(folder, "--allow-any-command")
        self.assertEqual((code, report["steps"][2]["status"]), (0, "PASS"))
        # Preserves --allow-any-command when re-running after another failure.
        (folder / "brief.md").write_text((folder / "brief.md").read_text() + "\nTODO: finish\n")
        code, report = self.report(folder, "--allow-any-command", "--timeout", "30")
        self.assertEqual(code, 1)
        self.assertIn("--allow-any-command --timeout 30", report["next_steps"][1])
        # python3 means the Python running the client, with -B so -I commands never write __pycache__.
        words, _ = challenge_demo.words_of("python3 -I x.py", challenge_demo.Limits(1, False))
        self.assertEqual(words, [sys.executable, "-B", "-I", "x.py"])

    def test_a_missing_run_command_or_sample_fails_and_reviewed_is_skipped(self) -> None:
        folder = self.example()
        text = (folder / "challenge.toml").read_text()
        head = text[:text.index("[[sample]]")]
        (folder / "challenge.toml").write_text(head + '[[sample]]\nfile = "samples/accepted.json"\nexpect = "accepted"\n')
        code, report = self.report(folder)
        self.assertEqual((code, report["failed"]), (1, 1))
        missing = [step for step in report["steps"] if step["status"] == "FAIL"][0]
        self.assertEqual((missing["file"], missing["expect"], missing["detail"]),
                         (None, "refused", "no [[sample]] that it must refuse"))
        self.assertIn('expect = "refused"', report["first_to_write"])
        # Real non-stub failures must NOT display the challenge-new stub disclaimer.
        _, _, err = self.demo(folder, output="human")
        self.assertNotIn("A folder that challenge new just wrote stops here by design", " ".join(err.split()))
        (folder / "challenge.toml").write_text(head.replace(RUN_LINE, ""))
        code, report = self.report(folder)
        self.assertEqual((code, report["steps"][-1]["detail"]),
                         (1, "it has no run command, so the demo cannot run it on a submission"))
        self.assertIn("a run command for [[verifier]] 1", report["first_to_write"])
        # A reviewed challenge has no program: its tests run, and step 4 is skipped with the reason.
        reviewed = head.replace(RUN_LINE, "").replace('"certified"', '"reviewed"')
        (folder / "challenge.toml").write_text(reviewed)
        code, report = self.report(folder)
        self.assertEqual((code, report["status"]), (0, "READY"))
        self.assertEqual([step["status"] for step in report["steps"]], ["PASS", "PASS", "PASS", "SKIPPED"])
        _, out, _ = self.demo(folder, output="human")
        self.assertIn("3 of 4 steps passed and 1 was skipped for the reason given", " ".join(out.split()))
        self.assertNotIn("Record:", out)

    def test_prose_readiness_refuses_todo_and_supports_allow_todo(self) -> None:
        folder = self.example()
        (folder / "brief.md").write_text((folder / "brief.md").read_text() + "\nTODO: finish brief\n")
        code, report = self.report(folder)
        self.assertEqual((code, report["status"]), (1, "NOT_READY"))
        self.assertEqual(report["steps"][1]["step"], "prose")
        self.assertEqual(report["steps"][1]["status"], "FAIL")
        self.assertIn("TODO:", report["first_to_write"])
        # --allow-todo lets authors test verifier mechanics before finishing prose, but reports
        # DRAFT_READY with non-zero exit code 2 (never 0 / READY / propose banner).
        code, report = self.report(folder, "--allow-todo")
        self.assertEqual((code, report["status"], report["steps"][1]["status"]), (2, "DRAFT_READY", "PASS"))
        self.assertNotIn("Open a Challenge proposal issue", " ".join(report["next_steps"]))
        self.assertIn("without --allow-todo", " ".join(report["next_steps"]))
        code, out, err = self.demo(folder, "--allow-todo", output="human")
        self.assertEqual((code, err), (2, ""))
        self.assertIn("challenge demo: DRAFT READY (--allow-todo)", out)
        self.assertIn("not yet ready to propose", " ".join(out.split()))
        self.assertNotIn("Open a Challenge proposal issue", out)
        # Missing heading still fails even with --allow-todo.
        (folder / "brief.md").write_text((folder / "brief.md").read_text().replace("## Conduct", "## Notes"))
        code, report = self.report(folder, "--allow-todo")
        self.assertEqual((code, report["status"], report["steps"][1]["status"]), (1, "NOT_READY", "FAIL"))

    def test_numeric_scalar_receipt_fields_surface_in_record_summary(self) -> None:
        # Top-level numeric scalar fields (e.g. certified_distinct_bad) surface in the Record line.
        metrics_folder = self.answering({
            "good": {"expect": "accepted", "exit": 0,
                     "lines": ['{"valid": true, "certified_distinct_bad": 2240, "per_n": 35.0}']},
            "bad": {"expect": "refused", "exit": 1, "lines": ['{"valid": false, "reason": "BAD"}']},
        })
        code, report = self.report(metrics_folder)
        self.assertEqual(code, 0)
        self.assertEqual(report["record"][0]["fields"]["certified_distinct_bad"], 2240)
        self.assertEqual(report["record"][0]["fields"]["per_n"], 35.0)
        _, out, _ = self.demo(metrics_folder, output="human")
        self.assertIn("certified_distinct_bad 2240", " ".join(out.split()))

    def test_without_tomllib_it_says_it_needs_python_3_11(self) -> None:
        # Python 3.10, which the client on PyPI supports, has no tomllib. Simulated here: an import
        # of a module that sys.modules maps to None fails as it would there.
        folder = self.example()
        with mock.patch.dict(sys.modules, {"tomllib": None}):
            code, out, _ = self.demo(folder)
            human = self.demo(folder, output="human")
        report = json.loads(out)
        self.assertEqual((code, report["status"], report["reason_code"]), (2, "ERROR", "PYTHON_3_11_NEEDED"))
        self.assertIn("needs Python 3.11 or newer", report["message"])
        self.assertEqual(human[0], 2)
        self.assertIn("rerun it with Python 3.11 or newer", human[2])
        self.assertEqual(list(folder.rglob("__pycache__")), [])  # nothing ran
        source = Path(challenge_demo.__file__)
        ast.parse(source.read_text(), filename=str(source), feature_version=(3, 10))

    def test_usage_errors_exit_2_and_run_nothing(self) -> None:
        empty = self.parent / "empty"
        empty.mkdir()
        for folder, reason in ((self.parent / "nowhere", "CHALLENGE_FOLDER_MISSING"),
                               (empty, "CHALLENGE_TOML_MISSING")):
            with self.subTest(reason):
                code, out, _ = self.demo(folder)
                self.assertEqual((code, json.loads(out)["reason_code"]), (2, reason))
        for wrong in ("0", "-5", "1.5", "ten", str(challenge_demo.MAX_TIMEOUT + 1)):
            with self.subTest(wrong):
                code, out, _ = self.demo(self.parent, "--timeout", wrong)
                self.assertEqual((code, json.loads(out)["reason_code"]), (2, "ARGUMENTS_INVALID"))
        # Invoking `challenge demo` with no folder prints actionable example commands.
        with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()):
            code = devex_cli.main(["challenge", "demo", "--format", "json"])
        payload = json.loads(out.getvalue())
        self.assertEqual((code, payload["reason_code"]), (2, "CHALLENGE_FOLDER_REQUIRED"))
        self.assertIn("./pvfast challenge demo research/discovery/tests/fixtures/small-primes",
                      payload["next_action"])
        self.assertIn("./pvfast challenge new <name> --verifier certified --dir research",
                      payload["next_action"])

    def test_help_says_whose_code_runs_in_plain_words(self) -> None:
        with redirect_stdout(StringIO()) as out, self.assertRaises(SystemExit):
            devex_cli.parser().parse_args(["challenge", "demo", "--help"])
        text = " ".join(out.getvalue().split())
        for words in ("runs this folder's verifier on your machine, as you", "run only code you trust",
                      "uses no network and no shell",
                      "gets only PATH, HOME, TMPDIR, the locale and toolchain homes",
                      "--allow-any-command", "--allow-todo", "never a refusal", "Needs Python 3.11 or newer",
                      "Exit status: 0 ready to propose, 1 not ready (a step failed), "
                      "2 draft ready (--allow-todo only, TODO checks skipped) or the demo could not run",
                      "./pvfast challenge demo research/small-fri"):
            self.assertIn(words, text)
        self.assertIn("challenge demo runs its tests and samples on your machine", devex_cli.COMMAND_GROUPS)
        self.assertEqual(
            set(challenge_demo.KEPT_VARIABLES),
            {"PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "LC_CTYPE",
             "VIRTUAL_ENV", "CARGO_HOME", "RUSTUP_HOME", "ELAN_HOME"},
        )


if __name__ == "__main__":
    unittest.main()

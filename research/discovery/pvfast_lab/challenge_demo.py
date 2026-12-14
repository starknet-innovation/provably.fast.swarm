"""`pvfast challenge demo FOLDER`: run one challenge's verifier on this machine and say in plain
words whether the challenge is ready to propose.

It is for the challenge's own author, before proposing it. Each step is reported PASS, FAIL or
SKIPPED with its reason:

  1. challenge.toml passes scripts/challenges.py, the check `validate` and the registry build run;
  2. each [[verifier]]'s tests command passes, run from the challenge's folder;
  3. each verifier that is a program gives every [[sample]] the verdict challenge.toml expects. The
     contract is the one of the stubs `challenge new` writes: exit 0 accepted, 1 refused, 2 the
     verifier's own failure, with the receipt as the last line. A 2, a timeout, a status outside the
     contract, no receipt, a receipt whose verdict disagrees with the exit status or a program that
     cannot start is the verifier's fault, never a refusal.

It runs code from the folder it is given, as the user who runs it, and does not sandbox it: that
code can read the user's files and use the network. What the demo does: no shell (each command is
split with shlex), a time limit and an output limit on each command, every process a command
leaves in its group killed when it ends, the challenge's folder as the working directory, stdin
closed, and only the variables in KEPT_VARIABLES from the environment, so tokens kept in other
variables do not reach it. Only commands whose first word is python3 run, as the Python
running this client, unless the user allows any command. The demo itself uses no network.

Reading TOML needs tomllib, so the demo needs Python 3.11 or newer; on 3.10 it says so and stops."""
from __future__ import annotations

import dataclasses
import json
import math
import os
import platform
import re
import select
import shlex
import signal
import subprocess
import sys
import tempfile
import textwrap
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .challenge_new import PROPOSE, VALIDATOR, validator_module
from .devex import DevexError

SCHEMA = "provably.fast/challenge-demo/v1"
DEFAULT_TIMEOUT = 600  # seconds for each command; the stubs' own controls allow 600 to 3600
MAX_TIMEOUT = 86_400
# The only environment variables a command gets: where programs and temporary files are, the home
# folder, toolchain homes (virtualenv, Rust, Lean) and the locale. None of them holds a secret, so
# a token kept in another variable does not reach the command. That is all this protects: the
# command runs as the user and can still read files under HOME.
KEPT_VARIABLES = (
    "PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "LC_CTYPE",
    "VIRTUAL_ENV", "CARGO_HOME", "RUSTUP_HOME", "ELAN_HOME",
)
MAX_OUTPUT = 64 * 1024 * 1024  # bytes a command may print before the demo stops it
TAIL_BYTES = 256 * 1024  # how much of the end of the output is read back
TAIL_LINES = 12  # how many lines of it a report shows
INPUT = "{input}"  # where a run command takes the sample's file (scripts/challenges.py, INPUT)
CONTRACT = {0: "accepted", 1: "refused"}
SAYS = {"ACCEPTED": "accepted", "REJECTED": "refused"}  # a receipt's verdict, as the stubs write it
FAULT = "verifier_fault"
# The receipt fields a record line is about: the verdict and the score, under the names the
# stubs and the verifiers here use (Falcon's score is score_l2_gas, a certified count is count),
# plus any other top-level numeric scalar metric (such as certified_distinct_bad).
RECORD_FIELDS = ("verdict", "valid", "reason_code", "score", "count")
RECORD_IGNORED_NUMBERS = frozenset({"schema_version", "version"})
UNITTEST_FAILURE = re.compile(r"^(?:FAIL|ERROR): (\S+) \(([^)\s]+)\)$")
SEPARATORS = ("=" * 20, "-" * 20)


@dataclasses.dataclass(frozen=True)
class Limits:
    timeout: int
    allow_any_command: bool


def need_python_3_11() -> None:
    try:
        import tomllib  # noqa: F401  # Python 3.11 or newer
    except ImportError:
        raise DevexError(
            "PYTHON_3_11_NEEDED",
            f"challenge demo reads challenge.toml, which needs Python 3.11 or newer; this is Python "
            f"{platform.python_version()}",
            next_action="challenge demo reads challenge.toml with tomllib, which came with Python "
                        "3.11: rerun it with Python 3.11 or newer") from None


def challenge_folder(path: Path) -> Path:
    if path.name == "challenge.toml" and path.is_file():
        path = path.parent
    if not path.is_dir():
        raise DevexError("CHALLENGE_FOLDER_MISSING", f"{path} is not a folder; nothing was run",
                         next_action="Name the folder that holds challenge.toml, such as research/small-fri")
    if not (path / "challenge.toml").is_file():
        raise DevexError("CHALLENGE_TOML_MISSING", f"{path} holds no challenge.toml; nothing was run",
                         next_action="Name the folder that holds challenge.toml, or write one with "
                                     "./pvfast challenge new NAME")
    return path.resolve()


def child_environment() -> dict[str, str]:
    environment = {name: os.environ[name] for name in KEPT_VARIABLES if name in os.environ}
    environment.setdefault("PATH", os.defpath)
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    return environment


def words_of(command: str, limits: Limits) -> tuple[list[str] | None, str | None]:
    """The command's words, with python3 as the Python running this client; None and why when the
    demo will not run it."""
    try:
        words = shlex.split(command)
    except ValueError as exc:
        return None, f"it cannot be split into words: {exc}"
    if not words:
        return None, "the command is empty"
    if words[0] == "python3":
        # -B prevents __pycache__ pollution even when the command passes -I (which ignores PYTHONDONTWRITEBYTECODE).
        return [sys.executable, "-B", *words[1:]], None
    if not limits.allow_any_command:
        return None, (f"it starts with {words[0]!r}, not python3, so the demo did not run it; pass "
                      "--allow-any-command to run it as written")
    return words, None


def printable(line: str) -> str:
    """A line of a command's output as a report may show it: no terminal control characters."""
    return "".join(char if char.isprintable() or char == "\t" else "?" for char in line)[:300]


def tail(handle) -> list[str]:
    """The last lines of a command's output, at most TAIL_BYTES of it."""
    size = handle.seek(0, os.SEEK_END)
    handle.seek(max(0, size - TAIL_BYTES))
    lines = handle.read().decode("utf-8", "replace").splitlines()
    return lines[1:] if size > TAIL_BYTES else lines  # the first line read may be cut


def last_line(handle) -> str:
    """The last line of output that is not blank, however long: read back from the end in pieces
    until the line's start. The output limit keeps it within MAX_OUTPUT."""
    position = handle.seek(0, os.SEEK_END)
    pieces: list[bytes] = []
    seen_text = False
    while position > 0:
        start = max(0, position - TAIL_BYTES)
        handle.seek(start)
        piece = handle.read(position - start)
        pieces.append(piece)
        position = start
        body = piece if seen_text else piece.rstrip()
        seen_text = seen_text or bool(body)
        if seen_text and b"\n" in body:
            break
    found = b"".join(reversed(pieces)).rstrip()
    return found.rsplit(b"\n", 1)[-1].decode("utf-8", "replace")


def end_probe(process: subprocess.Popen) -> Callable[[], bool]:
    """A test of whether the command has ended that leaves it unreaped, so its process group id
    stays its own until stop() has killed what is left in the group. os.waitid does this on Linux
    and, from Python 3.13, on macOS; on macOS before 3.13 a kqueue watch on the command does."""
    if hasattr(os, "waitid"):
        return lambda: os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None
    queue = select.kqueue()  # closed with the probe, when run() returns
    try:
        queue.control([select.kevent(process.pid, select.KQ_FILTER_PROC, select.KQ_EV_ADD,
                                     select.KQ_NOTE_EXIT)], 0, 0)
    except ProcessLookupError:  # it has ended already
        queue.close()
        return lambda: True
    seen: list = []  # the exit is reported once, and kept here

    def probe() -> bool:
        if not seen:
            seen.extend(queue.control(None, 1, 0))
        return bool(seen)
    return probe


def stop(process: subprocess.Popen) -> None:
    """Kill every process left in the command's group, whether the command is still running or has
    ended, then reap the command. A process that left the group (setsid) is not followed."""
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        # macOS refuses killpg() for a group whose only member has ended: kill the command alone.
        try:
            process.kill()
        except ProcessLookupError:
            pass
    process.wait()


def output_size(*handles) -> int:
    return sum(os.fstat(handle.fileno()).st_size for handle in handles)


def run(words: list[str], folder: Path, limits: Limits, *, merge: bool) -> dict[str, Any]:
    """Run one command with no shell, from FOLDER, with the small environment and stdin closed. Its
    exit status is None when the demo stopped it ("time" or "output") or it could not start. Every
    process it leaves in its group is killed when it ends, so none outlives the step."""
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        started = time.monotonic()
        try:
            process = subprocess.Popen(words, cwd=folder, env=child_environment(), stdin=subprocess.DEVNULL,
                                       stdout=out, stderr=out if merge else err, start_new_session=True)
        except OSError as exc:
            return {"exit_status": None, "stopped": None, "seconds": 0.0, "stdout": [], "stderr": [],
                    "last_line": "", "error": f"{words[0]} cannot start: {exc.strerror or exc}"}
        stopped = None
        try:
            ended = end_probe(process)
            while stopped is None and not ended():
                elapsed = time.monotonic() - started
                if elapsed >= limits.timeout:
                    stopped = "time"
                elif output_size(out, err) > MAX_OUTPUT:
                    stopped = "output"
                else:  # the last look is at the time limit, so a command that ends after it is stopped
                    time.sleep(min(0.1, limits.timeout - elapsed))
        finally:
            stop(process)  # always, also on Ctrl-C: what the command started goes with it
        if stopped is None and output_size(out, err) > MAX_OUTPUT:
            stopped = "output"  # it printed past the limit and ended between two looks
        return {"exit_status": None if stopped else process.returncode, "stopped": stopped,
                "seconds": round(time.monotonic() - started, 1), "stdout": tail(out), "stderr": tail(err),
                "last_line": "" if stopped or merge else last_line(out), "error": None}


def stopped_words(ran: dict[str, Any], limits: Limits) -> str:
    if ran["stopped"] == "time":
        return f"it gave no answer within {limits.timeout} s, so the demo stopped it"
    return f"it printed more than {MAX_OUTPUT // (1024 * 1024)} MiB, so the demo stopped it"


def first_failure(lines: list[str]) -> dict[str, Any] | None:
    """The first failed test in unittest's output: its name, where it is and its last line."""
    for index, line in enumerate(lines):
        found = UNITTEST_FAILURE.match(line)
        if found is None:
            continue
        test, where = found.groups()
        message = None
        for later in lines[index + 2:]:
            if later.startswith(SEPARATORS):
                break
            if later.strip():
                message = later.strip().removeprefix("AssertionError: ")
        return {"test": test, "where": where.removesuffix("." + test), "message": message}
    return None


def finite(text: str) -> float:
    number = float(text)
    if not math.isfinite(number):
        raise ValueError(f"{text} is too large for JSON")
    return number


def not_json(text: str) -> None:
    raise ValueError(f"{text} is not JSON")


def last_object(line: str) -> dict[str, Any] | None:
    """The receipt: the last line printed, if it is one JSON object. Strict JSON: NaN, Infinity and
    numbers too large for a float are refused, so the report stays valid JSON."""
    try:
        found = json.loads(line, parse_constant=not_json, parse_float=finite)
    except (ValueError, RecursionError):
        return None
    return found if isinstance(found, dict) else None


def receipt_says(receipt: dict[str, Any]) -> tuple[str | None, str] | None:
    """The verdict the receipt itself states, in the stubs' words (verdict ACCEPTED or REJECTED, or
    valid true or false), and those words; the verdict is None for any other verdict. None when the
    receipt states no verdict."""
    if "verdict" in receipt:
        verdict = receipt["verdict"]
        return SAYS.get(verdict) if isinstance(verdict, str) else None, f"verdict {json.dumps(verdict)[:60]}"
    if isinstance(receipt.get("valid"), bool):
        return ("accepted" if receipt["valid"] else "refused"), f"valid {json.dumps(receipt['valid'])}"
    return None


def fault_of(ran: dict[str, Any], receipt: dict[str, Any] | None, limits: Limits) -> str | None:
    """Why a sample's run is the verifier's own fault, or None when it kept the contract: exit 0
    or 1, and a receipt, one strict JSON object, that states the same verdict if it states one."""
    code = ran["exit_status"]
    if ran["error"] is not None:
        return ran["error"]
    if ran["stopped"] is not None:
        return stopped_words(ran, limits)
    if code == 2:
        said = [str((receipt or {}).get(key))[:160] for key in ("reason_code", "reason", "message")
                if (receipt or {}).get(key)]
        return f"it failed on its own (exit status 2{': ' + ', '.join(said) if said else ''})"
    if code not in CONTRACT:
        return (f"it ended with exit status {code}, which the contract does not have (0 accepted, "
                "1 refused, 2 its own failure)")
    if receipt is None:
        return (f"it exited with status {code}, but its last line of output is not one strict JSON "
                "object, so there is no receipt")
    says = receipt_says(receipt)
    if says is not None and says[0] != CONTRACT[code]:
        return (f"its exit status {code} means {CONTRACT[code]}, but its receipt says {says[1]}; the "
                "two must agree")
    return None


def check_step(folder: Path, validator) -> tuple[dict[str, Any], dict | None]:
    """Step 1: the check scripts/challenges.py validate runs. Returns the parsed file when it passes."""
    path = folder / "challenge.toml"
    data, problems = validator.load(path)
    step = {"step": "check", "status": "PASS", "verifier": None, "kind": None, "fix": None,
            "problems": [problem.removeprefix(f"{validator.shown(path)}: ") for problem in problems]}
    if problems:
        count = len(problems)
        step |= {"status": "FAIL", "fix": f"challenge.toml: {step['problems'][0]}",
                 "detail": f"scripts/challenges.py validate finds {count} problem{'s' if count > 1 else ''}"}
        return step, None
    step["detail"] = ("scripts/challenges.py validate finds no problem: the fields are complete and the "
                      "files they name exist.")
    if data["challenge"]["status"] != "proposed":
        step["detail"] += " Its place in the registry is checked by scripts/challenges.py build --check."
    return step, data


def prose_step(data: dict, folder: Path, validator, *, allow_todo: bool = False) -> dict[str, Any]:
    """Step 2: offline readiness checks on challenge.toml prose fields, brief.md, rules.md and samples."""
    problems = validator.check_prose(data, folder, allow_todo=allow_todo)
    step: dict[str, Any] = {
        "step": "prose", "status": "PASS", "verifier": None, "kind": None, "fix": None,
        "problems": problems,
    }
    if problems:
        count = len(problems)
        step |= {
            "status": "FAIL",
            "fix": problems[0],
            "detail": f"brief, rules and placeholders check finds {count} problem{'s' if count > 1 else ''}",
        }
        return step
    step["detail"] = (
        "brief headings, rules sections and quality-review wording pass (--allow-todo skipped TODO: checks)"
        if allow_todo else
        "brief headings, rules sections, quality-review wording and TODO: checks pass"
    )
    return step


def tests_step(number: int, verifier: dict, folder: Path, limits: Limits) -> dict[str, Any]:
    """Step 2, for one verifier: its tests command, run from the challenge's folder."""
    step = {"step": "tests", "status": "FAIL", "verifier": number, "kind": verifier["kind"],
            "command": verifier["tests"], "exit_status": None, "seconds": None, "stopped": None,
            "output_tail": [], "failure": None, "fix": None}
    name = f"the tests of verifier {number}"
    words, refusal = words_of(verifier["tests"], limits)
    if refusal is not None:
        step |= {"detail": f"not run: {refusal}", "fix": f"{name}: {refusal}"}
        return step
    ran = run(words, folder, limits, merge=True)
    step |= {"exit_status": ran["exit_status"], "seconds": ran["seconds"], "stopped": ran["stopped"],
             "output_tail": [printable(line) for line in ran["stdout"][-TAIL_LINES:]]}
    if ran["error"] is not None:
        step |= {"detail": f"not run: {ran['error']}", "fix": f"{name}: {ran['error']}"}
    elif ran["stopped"] is not None:
        step |= {"detail": stopped_words(ran, limits),
                 "fix": f"{name}: {stopped_words(ran, limits)}; make them finish sooner, or pass a "
                        "larger --timeout"}
    elif ran["exit_status"] == 0:
        step |= {"status": "PASS", "detail": f"the command exited with status 0 in {ran['seconds']} s"}
    else:
        failure = first_failure(ran["stdout"])
        step |= {"failure": failure,
                 "detail": f"the command exited with status {ran['exit_status']} after {ran['seconds']} s"}
        step["fix"] = (f"{failure['test']} ({failure['where']}) in {name}: {failure['message']}"
                       if failure is not None and failure["message"] else
                       f"{name}, so that `{verifier['tests']}` exits with status 0")
    return step


def judge(step: dict[str, Any], ran: dict[str, Any], limits: Limits) -> None:
    """Fill in a sample step's outcome, status and reason from its run. Exit 0 with a receipt is
    accepted, 1 with a receipt refused; everything else is the verifier's own fault, never a refusal."""
    expect, file, receipt = step["expect"], step["file"], step["receipt"]
    code = ran["exit_status"]
    why = fault_of(ran, receipt, limits)
    step["outcome"] = FAULT if why is not None else CONTRACT[code]
    if why is not None:
        step["detail"] = (f"{why}. That is the verifier's fault, not a refusal; challenge.toml expects "
                          f"{expect}.")
        step["fix"] = f"the verifier, run by `{step['command']}`: on {file} {why}"
    elif step["outcome"] == expect:
        reason = receipt.get("reason_code") or receipt.get("reason") if expect == "refused" else None
        step |= {"status": "PASS", "detail": f"{expect}, as challenge.toml expects (exit status {code}"
                                             f"{', ' + str(reason)[:160] if reason else ''})"}
    else:
        step["detail"] = f"{step['outcome']} (exit status {code}), but challenge.toml expects {expect}"
        step["fix"] = (f"the verifier or the sample: {file} must be {expect}, and the verifier "
                       f"{step['outcome']} it")


def sample_step(sample: dict, number: int, verifier: dict, folder: Path, limits: Limits,
                validator, *, allow_todo: bool = False) -> dict[str, Any]:
    """Step 3, for one sample: the verifier's run command on its file."""
    step = {"step": "sample", "status": "FAIL", "verifier": number, "kind": verifier["kind"],
            "command": verifier["run"], "file": sample["file"], "expect": sample["expect"],
            "outcome": None, "exit_status": None, "seconds": None, "stopped": None, "receipt": None,
            "output_tail": [], "fix": None}
    words, refusal = words_of(verifier["run"], limits)
    if refusal is not None:
        step |= {"detail": f"not run: {refusal}", "fix": f"the run command of verifier {number}: {refusal}"}
        return step
    # The validator checked that the file is inside the folder, but the tests have run since then,
    # so it is checked again (path confinement, bounded size, and TODO: placeholders on the exact
    # bytes read before running the verifier). An absolute path never reads as an option, whatever
    # the file's name.
    try:
        path = (folder / sample["file"]).resolve(strict=True)
    except (OSError, RuntimeError):
        path = None
    if path is None or not path.is_relative_to(folder) or not path.is_file():
        moved = (f"{sample['file']} is no longer a file inside this folder: it changed after "
                 "challenge.toml was checked")
        step |= {"detail": f"not run: {moved}", "fix": f"[[sample]] {sample['file']}: {moved}"}
        return step
    raw, size_err = validator._read_bounded_bytes(path)
    if size_err is not None:
        step |= {"detail": f"not run: {sample['file']} {size_err}",
                 "fix": f"[[sample]] {sample['file']}: {sample['file']} {size_err}"}
        return step
    ran = run([word.replace(INPUT, str(path)) for word in words], folder, limits, merge=False)
    step |= {"exit_status": ran["exit_status"], "seconds": ran["seconds"], "stopped": ran["stopped"],
             "receipt": last_object(ran["last_line"]),
             "output_tail": [printable(line) for line in ran["stderr"][-TAIL_LINES:]]}
    judge(step, ran, limits)
    if step["status"] == "PASS" and not allow_todo and raw is not None and validator.TODO_MARKER_BYTES.search(raw):
        step |= {
            "status": "FAIL",
            "detail": f"{step['detail']}; however {sample['file']} still contains a TODO: placeholder",
            "fix": f"[[sample]] {sample['file']}: replace the TODO: placeholder",
        }
    return step


def setup_step(number: int, verifier: dict, detail: str, fix: str, expect: str | None = None) -> dict[str, Any]:
    """A sample step for something challenge.toml does not have yet: a run command or a sample."""
    return {"step": "sample", "status": "FAIL", "verifier": number, "kind": verifier["kind"],
            "command": verifier.get("run"), "file": None, "expect": expect, "outcome": None,
            "exit_status": None, "seconds": None, "stopped": None, "receipt": None, "output_tail": [],
            "detail": detail, "fix": fix}


def sample_steps(data: dict, folder: Path, limits: Limits, validator,
                 *, allow_todo: bool = False) -> list[dict[str, Any]]:
    """Step 3: each verifier that is a program, on each of its samples."""
    verifiers, steps = data["verifier"], []
    samples = [(validator.sample_verifier(sample, verifiers)[0], sample) for sample in data.get("sample", [])]
    for index, verifier in enumerate(verifiers):
        number = index + 1
        if verifier["kind"] not in validator.PROGRAM_KINDS:
            steps.append({**setup_step(number, verifier, "a reviewed verifier has no program to run: "
                                       "people review each result", None), "status": "SKIPPED"})
            continue
        if "run" not in verifier:
            steps.append(setup_step(
                number, verifier, "it has no run command, so the demo cannot run it on a submission",
                f"a run command for [[verifier]] {number}: the command that runs it on one submission, "
                f"with {INPUT} where the submission's file goes"))
            continue
        mine = [sample for owner, sample in samples if owner == index]
        for expect, verb in (("accepted", "accept"), ("refused", "refuse")):
            if not any(sample["expect"] == expect for sample in mine):
                steps.append(setup_step(
                    number, verifier, f"no [[sample]] that it must {verb}",
                    f'a [[sample]] verifier {number} must {verb}: a file in this folder, with expect = "{expect}"',
                    expect))
        steps += [sample_step(sample, number, verifier, folder, limits, validator, allow_todo=allow_todo)
                  for sample in mine]
    return steps


def first_to_write(steps: list[dict[str, Any]]) -> str | None:
    """What to write first: the file's problems, then a verifier that fails on its own, then the
    tests, then a missing run command or sample, then a wrong verdict, then brief/rules/TODO prose."""
    failed = [step for step in steps if step["status"] == "FAIL"]
    order = (lambda step: step["step"] == "check",
             lambda step: step.get("outcome") == FAULT,
             lambda step: step["step"] == "tests",
             lambda step: step["step"] == "sample" and step["file"] is None,
             lambda step: step["step"] == "sample",
             lambda step: True)
    for wanted in order:
        for step in failed:
            if wanted(step):
                return step["fix"]
    return None


def is_stub_failure(step: dict[str, Any]) -> bool:
    """True only when a failed step actually hit a placeholder sentinel written by `challenge new`."""
    if step.get("status") != "FAIL":
        return False
    if step["step"] == "tests":
        message = (step.get("failure") or {}).get("message") or ""
        return message.startswith("Write ")
    if step["step"] == "sample":
        receipt = step.get("receipt") or {}
        for key in ("reason", "reason_code"):
            value = receipt.get(key)
            if isinstance(value, str) and value.endswith("_NOT_WRITTEN"):
                return True
        return "_NOT_WRITTEN" in str(step.get("detail") or "")
    return False


def record_lines(steps: list[dict[str, Any]], deciders: list[str]) -> list[dict[str, Any]]:
    """For each accepted sample of a verifier whose kind decides the record ([rules] verified_by),
    the receipt's verdict, score and top-level numeric metric fields, as the verifier printed them."""
    rows = []
    for step in steps:
        if (step["step"] == "sample" and step["status"] == "PASS" and step["outcome"] == "accepted"
                and step["kind"] in deciders):
            receipt = step["receipt"]
            fields = {
                key: field for key, field in receipt.items()
                if key in RECORD_FIELDS or key.startswith("score_")
                or (isinstance(field, (int, float)) and not isinstance(field, bool)
                    and key not in RECORD_IGNORED_NUMBERS)
            }
            rows.append({"verifier": step["verifier"], "kind": step["kind"], "file": step["file"],
                         "fields": fields, "receipt": receipt})
    return rows


def demo(folder: Path, *, timeout: int = DEFAULT_TIMEOUT, allow_any_command: bool = False,
         allow_todo: bool = False) -> dict[str, Any]:
    """Run the challenge in FOLDER on this machine and report each step."""
    need_python_3_11()
    folder = challenge_folder(folder)
    if not VALIDATOR.is_file():
        raise DevexError("CHALLENGE_VALIDATOR_MISSING", "scripts/challenges.py is not beside this client",
                         next_action="Run challenge demo from a checkout of the provably.fast repository")
    validator = validator_module()
    limits = Limits(timeout, allow_any_command)
    check, data = check_step(folder, validator)
    steps = [check]
    deciders = list(data["rules"]["verified_by"]) if data is not None else []
    if data is None:
        steps.append({"step": "prose", "status": "SKIPPED", "verifier": None, "kind": None, "fix": None,
                      "problems": [], "detail": "challenge.toml is not valid, so brief and rules were not checked"})
        for name in ("tests", "sample"):
            steps.append({"step": name, "status": "SKIPPED", "verifier": None, "kind": None, "fix": None,
                          "detail": "challenge.toml is not valid, so no command was run"})
    else:
        steps.append(prose_step(data, folder, validator, allow_todo=allow_todo))
        steps += [tests_step(number, verifier, folder, limits)
                  for number, verifier in enumerate(data["verifier"], 1)]
        steps += sample_steps(data, folder, limits, validator, allow_todo=allow_todo)
    failed = sum(step["status"] == "FAIL" for step in steps)
    fix = first_to_write(steps)
    again_strict_parts = ["./pvfast", "challenge", "demo", shlex.quote(str(folder))]
    if allow_any_command:
        again_strict_parts.append("--allow-any-command")
    if timeout != DEFAULT_TIMEOUT:
        again_strict_parts += ["--timeout", str(timeout)]
    again_strict = " ".join(again_strict_parts)
    again = f"{again_strict} --allow-todo" if allow_todo else again_strict
    if failed:
        status = "NOT_READY"
        next_steps = [f"Write first: {fix}", f"Run the demo again: {again}"]
    elif allow_todo:
        status = "DRAFT_READY"
        next_steps = [
            "Replace every remaining TODO: placeholder in challenge.toml, brief.md, rules.md and samples/.",
            f"Run the demo without --allow-todo before proposing: {again_strict}",
        ]
    else:
        status = "READY"
        next_steps = [PROPOSE]
    return {"schema": SCHEMA, "status": status, "folder": str(folder),
            "interpreter": sys.executable, "timeout_seconds": timeout,
            "environment": sorted(child_environment()), "steps": steps, "failed": failed,
            "first_to_write": fix, "verified_by": deciders, "record": record_lines(steps, deciders),
            "next_steps": next_steps}


def wrap(text: str, indent: str = "") -> str:
    """One paragraph at 100 columns; paths and commands are never broken."""
    return textwrap.fill(text, width=100, subsequent_indent=indent, break_on_hyphens=False,
                         break_long_words=False)


def step_lines(step: dict[str, Any]) -> list[str]:
    kind = f"verifier {step['verifier']}, {step['kind']}" if step["verifier"] else None
    if step["step"] == "check":
        label = "challenge.toml"
    elif step["step"] == "prose":
        label = "brief and rules"
    elif step["step"] == "tests":
        label = f"tests ({kind})" if kind else "tests"
    elif step.get("file"):
        label = f"sample {step['file']} ({kind})"
    else:
        label = f"samples ({kind})" if kind else "samples"
    indent = " " * 9
    lines = [wrap(f"{step['status']:<8} {label}: {step['detail']}", indent)]
    if step.get("failure"):
        failure = step["failure"]
        lines.append(wrap(f"{indent}first failure: {failure['test']} ({failure['where']}): "
                          f"{failure['message']}", indent))
    lines += [f"{indent}- {problem}" for problem in step.get("problems", [])]
    if step["status"] == "FAIL" and step.get("command"):
        lines.append(f"{indent}command: {step['command']}")
    if step["status"] == "FAIL" and step.get("output_tail"):
        what = "its output" if step["step"] == "tests" else "its error output"
        lines.append(f"{indent}last lines of {what}:")
        lines += [f"{indent}| {line}" for line in step["output_tail"]]
    return lines


def human_text(report: dict[str, Any]) -> str:
    variables = ", ".join(report["environment"])
    lines = [f"challenge demo runs this folder's verifier on your machine, as you: {report['folder']}",
             wrap(f"Each command runs from that folder with no shell, is stopped after "
                  f"{report['timeout_seconds']} s, and gets only {variables} from your environment. "
                  "It can still read your files and use the network: run only code you trust. The "
                  "demo itself uses no network."), ""]
    for step in report["steps"]:
        lines += step_lines(step)
    steps = report["steps"]
    skipped = sum(step["status"] == "SKIPPED" for step in steps)
    if report["status"] == "DRAFT_READY":
        lines += ["", "challenge demo: DRAFT READY (--allow-todo)"]
        summary = (f"{len(steps) - skipped} of {len(steps)} steps passed"
                   + (f" and {skipped} {'was' if skipped == 1 else 'were'} skipped for the reason given"
                      if skipped else "")
                   + " with --allow-todo enabled. TODO: placeholder checks were skipped, so this draft "
                     "is not yet ready to propose: replace all TODO: placeholders and rerun without "
                     "--allow-todo before proposing.")
    elif report["status"] == "READY":
        lines += ["", f"challenge demo: {report['status']}"]
        summary = (f"{len(steps) - skipped} of {len(steps)} steps passed"
                   + (f" and {skipped} {'was' if skipped == 1 else 'were'} skipped for the reason given"
                      if skipped else "")
                   + ". That covers challenge.toml's fields and files, brief and rules readiness, the "
                     "verifier's tests and its verdict on each sample, not inputs no sample covers.")
    else:
        lines += ["", f"challenge demo: {report['status']}"]
        summary = f"{report['failed']} of {len(steps)} steps failed, so this challenge is not ready to propose."
        if any(is_stub_failure(step) for step in steps):
            summary += (" A folder that challenge new just wrote stops here by design: its tests and "
                        "its verifier are placeholders that fail until you write them.")
    lines.append(wrap(summary))
    deciders = " and ".join(report["verified_by"])
    for row in report["record"]:
        fields = ", ".join(f"{key} {json.dumps(field)}" for key, field in row["fields"].items())
        held = (f"its verdict and score fields are {fields}" if fields else
                f"it names no verdict or score field: {json.dumps(row['receipt'])[:200]}")
        lines.append(wrap(f"Record: [rules] verified_by names {deciders}, so verifier {row['verifier']} "
                          f"decides the record. For {row['file']} it printed a receipt; {held}. A record "
                          "line for this result would rest on that receipt; [rules] record says when a "
                          "result is a record."))
    if not report["record"] and any(step.get("outcome") == "accepted" and step["status"] == "PASS"
                                    for step in steps):
        lines.append(wrap(f"Record: [rules] verified_by names {deciders}; no verifier of a kind it names "
                          "accepted a sample here, so the demo shows no record line."))
    lines.append("next:")
    lines += [wrap(f"  {number}. {step}", "     ") for number, step in enumerate(report["next_steps"], 1)]
    return "\n".join(lines)

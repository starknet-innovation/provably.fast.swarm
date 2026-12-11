"""`pvfast challenge new NAME`: write the folder of a new challenge, offline.

It writes files and nothing else: no network, no account, no registry edit. The folder holds
challenge.toml (the format of rfcs/0003-challenge-toml.md), a brief and a Rules page from
challenge_templates/, a verifier stub of one of the four kinds whose tests fail until someone
writes the controls rfcs/0004-verifier-controls.md lists, and, for a verifier that is a program,
two placeholder samples: a submission it must accept and one it must refuse, which
`pvfast challenge demo` runs it on. Then it checks challenge.toml with the repository's
scripts/challenges.py, the same check the registry build runs.

Python 3.10 has no TOML reader (tomllib came with 3.11), and the client on PyPI still supports it.
Writing TOML needs no reader, so the folder is written on 3.10 too; only the check is skipped there,
and the report says so and gives the command to run with a newer Python."""
from __future__ import annotations

import datetime
import importlib.util
import json
import re
import shlex
import shutil
from pathlib import Path
from typing import Any

from .devex import DevexError

SCHEMA = "provably.fast/challenge-new/v1"
KINDS = ("certified", "measured", "kernel-checked", "reviewed")
NAME = re.compile(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*")
NAME_RULE = "3 to 40 lowercase letters, digits and single hyphens, starting with a letter"
TITLE_LIMIT = 120  # the longest title the challenge page shows (presentation.js)
TEMPLATES = Path(__file__).resolve().parent / "challenge_templates"
VALIDATOR = Path(__file__).resolve().parents[3] / "scripts" / "challenges.py"
MARKER = re.compile(r"@(NAME|TITLE|DATE_LONG)@")
MONTHS = ("January", "February", "March", "April", "May", "June", "July", "August", "September",
          "October", "November", "December")
# The program each stub's kind runs on one submission, and the file type a submission has.
PROGRAMS = {"certified": "check.py", "kernel-checked": "check.py", "measured": "score.py"}
SAMPLE_SUFFIX = {"certified": ".json", "kernel-checked": ".lean", "measured": ".patch"}
PROPOSE = ("Open a Challenge proposal issue in the provably.fast repository and link this folder. A "
           "maintainer opens the site; docs/contribute-a-challenge.md lists the steps that takes.")


def next_steps(kind: str, folder: Path) -> list[str]:
    steps = ["Replace every TODO in challenge.toml, brief.md and rules.md."]
    if kind == "reviewed":
        steps.append("Write the review-record rule in rules.md and challenge.toml ([rules] record), "
                     "then replace each failing test in verifier/tests/test_reviews.py against your "
                     "record file.")
    else:
        steps.append("Write the verifier in verifier/, then each failing test in verifier/tests/. A control "
                     "is an input with the result the verifier must give for it.")
        steps.append("Replace the two files in samples/ with a submission the verifier must accept "
                     "and one it must refuse.")
    steps += [f"Check it on your machine: ./pvfast challenge demo {shlex.quote(str(folder))}",
              PROPOSE]
    return steps


def sample_placeholder(kind: str, expect: str) -> str:
    """A placeholder submission, in the file type of the kind's submissions."""
    verb = {"accepted": "accept", "refused": "refuse"}[expect]
    if kind == "certified":
        return json.dumps({"TODO": f"Replace this file with an input the verifier must {verb}."}) + "\n"
    if kind == "kernel-checked":
        return f"-- TODO: replace this file with a proof the checker must {verb}.\n"
    return f"TODO: replace this file with a patch the evaluator must {verb}.\n"


def check_name(name: str) -> None:
    if not (3 <= len(name) <= 40 and NAME.fullmatch(name)):
        raise DevexError(
            "CHALLENGE_NAME_INVALID", f"{name!r} cannot be a challenge name",
            next_action=f"Pick a name of {NAME_RULE}, for example small-fri")


def check_title(title: str) -> None:
    # Counted in UTF-16 units, as scripts/challenges.py and the sites count it: an emoji is two.
    if not title.strip() or len(title.encode("utf-16-le")) // 2 > TITLE_LIMIT or not title.isprintable():
        raise DevexError(
            "CHALLENGE_TITLE_INVALID", f"the title must be one line of 1 to {TITLE_LIMIT} characters",
            next_action="Pass --title with one line a newcomer can follow")


def challenge_toml(name: str, title: str, kind: str, today: datetime.date) -> str:
    """The new challenge's challenge.toml: proposed, with TODO text where only its host can write."""
    def quoted(text: str) -> str:
        return json.dumps(text, ensure_ascii=False)  # a valid TOML basic string for printable text

    measured = kind == "measured"
    topic = name.upper().replace("-", "_")[:32]
    lines = [
        "# This challenge, described in one file. Paths are relative to this file. The fields are",
        "# explained in rfcs/0003-challenge-toml.md of the provably.fast repository. Check it with",
        "#   python3 scripts/challenges.py validate FOLDER",
        "# and run its tests and samples on your machine with",
        "#   ./pvfast challenge demo FOLDER",
        "format = 1",
        "",
        "[challenge]",
        f"id = {quoted(name)}",
        f"title = {quoted(title)}",
        "# proposed until a maintainer opens it. Opening it sets the status to open and adds the",
        "# date it opened, its site, its bulletin topic and its research graph's digest, such as:",
        f"#   opened = {today.isoformat()}",
        f"#   site = {quoted(name + '.provably.fast')}",
        f"#   topic = {quoted(topic)}",
        'status = "proposed"',
    ]
    if measured:
        lines += ["# Where the evaluator runs and what it measures, and the files a patch may change.",
                  'host = "TODO: the evaluator machine and the number it measures"',
                  'files = "TODO: the files a patch may change"']
    lines += ['note = "TODO: one or two sentences for the list of challenges."', "",
              "[brief]", 'file = "brief.md"', "",
              "[rules]", 'file = "rules.md"', 'version = "1"', f"effective = {today.isoformat()}",
              'record = "TODO: the rule that makes an accepted result the record."',
              "# The verifiers below that decide the record, by kind.",
              f"verified_by = [{quoted(kind)}]",
              "# How a result's credit is split, in shares that add up to 1: record, break (a catch),",
              "# built (work others built on) or ledger (an accepted row of the record).",
              "credit = { record = 1 }",
              "weekly_points = 1000"]
    if measured:
        lines += ["# How many jobs one participant may send the evaluator each day.", "daily_jobs = 100"]
    lines += ["daily_posts = 400", "",
              "[[rules.changes]]", 'version = "1"', f"effective = {today.isoformat()}",
              'summary = "The first rules."', "",
              "[[verifier]]", f"kind = {quoted(kind)}", 'path = "verifier"',
              "# Run from this folder, offline. "
              + ("Its tests fail until the record checks are written."
                 if kind == "reviewed" else "Its tests fail until the controls are written."),
              "# Drop -I -S if your tests need a virtualenv or third-party packages; for Rust/Lean",
              "# commands that do not start with python3, pass --allow-any-command to challenge demo.",
              'tests = "python3 -I -S -m unittest discover -s verifier/tests -t verifier"']
    if kind in PROGRAMS:
        suffix = SAMPLE_SUFFIX[kind]
        lines += ["# Runs the verifier on one submission, from this folder; {input} is its file. It",
                  "# exits 0 when the submission is accepted, 1 when it is refused, and 2 when the",
                  "# verifier itself failed, and prints its receipt as its last line.",
                  f'run = "python3 -I verifier/{PROGRAMS[kind]} {{input}}"', "",
                  "# Submissions and the verdict the verifier must give each. pvfast challenge demo",
                  "# runs the verifier on them. Replace both files with real ones.",
                  "[[sample]]", f'file = "samples/accepted{suffix}"', 'expect = "accepted"', "",
                  "[[sample]]", f'file = "samples/refused{suffix}"', 'expect = "refused"']
    if measured:
        lines += ["", "[held_out]",
                  "# Made once per season on the evaluator machine by the generator, never committed.",
                  'generator = "verifier/hidden.py"',
                  "size = 32  # TODO: how many inputs the set holds",
                  "# sha256: the set's SHA-256 as the evaluator reports it, added by a pull request",
                  "# once the set is made."]
    return "\n".join(lines) + "\n"


def scaffold_files(name: str, title: str, kind: str, today: datetime.date) -> dict[str, str]:
    """Every file of the new folder, by its path inside the folder."""
    values = {"NAME": name, "TITLE": title,
              "DATE_LONG": f"{today.day} {MONTHS[today.month - 1]} {today.year}"}

    def render(path: Path) -> str:  # one pass, so a title that holds a marker stays as typed
        return MARKER.sub(lambda match: values[match.group(1)], path.read_text("utf-8"))

    files = {"challenge.toml": challenge_toml(name, title, kind, today),
             "brief.md": render(TEMPLATES / "brief.md"), "rules.md": render(TEMPLATES / "rules.md")}
    stubs = TEMPLATES / kind
    for path in sorted(stubs.rglob("*")):
        if path.is_file() and path.suffix in (".py", ".md") and "__pycache__" not in path.parts:
            files["verifier/" + path.relative_to(stubs).as_posix()] = render(path)
    if kind in PROGRAMS:
        for expect in ("accepted", "refused"):
            files[f"samples/{expect}{SAMPLE_SUFFIX[kind]}"] = sample_placeholder(kind, expect)
    return files


def validator_module():
    """scripts/challenges.py of the checkout this client runs from. Loading it needs tomllib
    (Python 3.11 or newer) and the file; callers check both first."""
    spec = importlib.util.spec_from_file_location("pvfast_challenges_validator", VALIDATOR)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def validate(folder: Path) -> dict[str, Any]:
    """Check challenge.toml with scripts/challenges.py, where this Python can run it."""
    command = f"python3 scripts/challenges.py validate {shlex.quote(str(folder.resolve()))}"
    try:
        import tomllib  # noqa: F401  # Python 3.11 or newer
    except ImportError:
        return {"status": "SKIPPED", "reason": "PYTHON_3_11_NEEDED", "command": command,
                "detail": "checking challenge.toml needs Python 3.11 or newer, which reads TOML"}
    if not VALIDATOR.is_file():
        return {"status": "SKIPPED", "reason": "VALIDATOR_NOT_FOUND", "command": command,
                "detail": "scripts/challenges.py is not beside this client; run the check from a "
                          "checkout of the provably.fast repository"}
    _, problems = validator_module().load(folder / "challenge.toml")
    if problems:
        return {"status": "FAIL", "command": command, "problems": problems}
    return {"status": "PASS", "command": command}


def new_challenge(name: str, *, parent: Path, kind: str, title: str | None = None,
                  today: datetime.date | None = None) -> dict[str, Any]:
    """Write PARENT/NAME/ and check it. Refuses a bad name and a folder that already exists."""
    check_name(name)
    if kind not in KINDS:
        raise DevexError("CHALLENGE_VERIFIER_INVALID", f"{kind!r} is not a verifier kind",
                         next_action=f"Pass --verifier with one of {', '.join(KINDS)}")
    title = f"TODO: what {name} asks, in one line a newcomer can follow" if title is None else title
    check_title(title)
    files = scaffold_files(name, title, kind, today or datetime.date.today())
    if not parent.is_dir():
        raise DevexError("CHALLENGE_FOLDER_MISSING", f"{parent} is not a folder; nothing was written",
                         next_action="Create it first, or pass --dir with a folder that exists")
    folder = parent / name
    try:
        folder.mkdir()
    except FileExistsError:
        raise DevexError("CHALLENGE_EXISTS", f"{folder} already exists; nothing was written",
                         next_action=f"Pick another name, or move {folder} away first: "
                                     "challenge new never overwrites a folder") from None
    except OSError as exc:
        raise DevexError("CHALLENGE_WRITE_FAILED", f"cannot create {folder}: {exc.strerror}",
                         next_action="Pass --dir with a folder you can write to") from None
    try:
        for relative, text in files.items():
            (folder / relative).parent.mkdir(parents=True, exist_ok=True)
            (folder / relative).write_text(text, "utf-8")
    except OSError as exc:
        shutil.rmtree(folder, ignore_errors=True)  # only what this call created, a moment ago
        raise DevexError("CHALLENGE_WRITE_FAILED", f"cannot write in {folder}: {exc.strerror}",
                         next_action="Free some space or fix the folder's permissions, then rerun") from None
    check = validate(folder)
    return {"schema": SCHEMA, "status": "ERROR" if check["status"] == "FAIL" else "OK",
            "name": name, "folder": str(folder), "verifier": kind, "files": list(files),
            "check": check, "next_steps": next_steps(kind, folder)}


def human_text(report: dict[str, Any]) -> str:
    check = report["check"]
    lines = [f"challenge new: {report['status']}",
             f"wrote {report['folder']}/ (status proposed, {report['verifier']} verifier):"]
    lines += [f"  {path}" for path in report["files"]]
    if check["status"] == "PASS":
        lines.append("check: challenge.toml is valid (scripts/challenges.py)")
    elif check["status"] == "SKIPPED":
        lines += [f"check: skipped, {check['detail']}.", f"  Run it later: {check['command']}"]
    else:
        lines += ["check: challenge.toml is not valid. This is a bug in challenge new; please report it:"]
        lines += [f"  {problem}" for problem in check["problems"]]
    lines.append("next:")
    lines += [f"  {number}. {step}" for number, step in enumerate(report["next_steps"], 1)]
    return "\n".join(lines)

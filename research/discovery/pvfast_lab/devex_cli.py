from __future__ import annotations

import argparse
import difflib
import json
import os
import re
import sys
from pathlib import Path

from .research_bridge import (
    research_core_task,
    research_core_verify,
    task_v3_markdown,
)
from .devex import (
    DEFAULT_CAMPAIGN,
    DEFAULT_CONTEXT,
    DevexError,
    check_patch,
    doctor,
    error_payload,
    graph_snapshot,
    human_report,
    join_campaign,
    next_task,
    onboarding_markdown,
    onboarding_task,
    submission_preview,
    submissions,
    submit_draft,
    submit_previewed_patch,
    task_markdown,
    watch_submission,
)


BANNER = r"""
                                   _      _             __              _
 _ __   _ __   ___  __   __  __ _ | |__  | | _   _     / _|  __ _  ___ | |_
| '_ \ | '__| / _ \ \ \ / / / _` || '_ \ | || | | |   | |_  / _` |/ __|| __|
| |_) || |   | (_) | \ V / | (_| || |_) || || |_| | _ |  _|| (_| |\__ \| |_
| .__/ |_|    \___/   \_/   \__,_||_.__/ |_| \__, |(_)|_|   \__,_||___/ \__|
|_|                                          |___/
"""

COMMAND_GROUPS = """\
provably.fast participant CLI

  local:   join, doctor, next, graph, check, submit, submissions, watch
  hosted:  remote login, start, graph, claim, propose, submit, bulletin, ...
  agents:  onboard exports the complete challenge prompt for a coding agent
  help:    contribute lists ways to help beyond patches (leads, threads, map)
  hosts:   challenge new writes the folder of a new challenge, offline;
           challenge demo runs its tests and samples on your machine"""

QUICKSTART = """\
quickstart:
  ./pvfast join --source /path/to/proving   create a local participant context
  ./pvfast doctor                           check prerequisites
  ./pvfast next --claim                     take a task
  ./pvfast check candidate.patch            run the evaluator locally
  ./pvfast submit --dry-run candidate.patch preview; rerun without --dry-run
  ./pvfast contribute                       other ways to help (leads, threads)

output: text at a terminal, JSON when piped. Pass --format json (or set
PVFAST_FORMAT=json) to force the machine-readable contract.
run `./pvfast help <command>` for command options."""


FORMATS = ("json", "human")


def default_format() -> str:
    # Pipes and agents keep the JSON contract; a person at a terminal gets text.
    # PVFAST_FORMAT pins it for harnesses that run commands inside a pty.
    pinned = os.environ.get("PVFAST_FORMAT") or None
    if pinned is not None:
        # An unrecognised pin fails closed to JSON; main() also rejects it.
        return pinned if pinned in FORMATS else "json"
    return "human" if sys.stdout.isatty() else "json"


def explicit_format(argv: list[str]) -> str | None:
    """The --format a command line names, read before parsing so argument
    errors honour it too. The launcher mirrors this for old interpreters."""
    chosen = None
    for index, argument in enumerate(argv):
        if argument.startswith("--format="):
            chosen = argument.split("=", 1)[1]
        elif argument == "--format" and index + 1 < len(argv):
            chosen = argv[index + 1]
    return chosen if chosen in ("json", "human", "markdown") else None


class JsonArgumentParser(argparse.ArgumentParser):
    explicit_format: str | None = None  # set by main() from the raw argv

    def error(self, message: str) -> None:
        hint = self._did_you_mean(message)
        if (self.explicit_format or default_format()) in ("human", "markdown"):
            # usage + message on stderr, exit 2
            super().error(f"{message}\n\ndid you mean {hint}?" if hint else message)
        raise DevexError("ARGUMENTS_INVALID", message,
                         next_action=f"Did you mean {hint}?" if hint else None)

    def _did_you_mean(self, message: str) -> str | None:
        typo = re.search(r"invalid choice: '([^']+)'", message)
        names = [name for action in self._actions
                 if isinstance(action, argparse._SubParsersAction)
                 for name in action.choices]
        if not typo:
            return None
        # A truncated command ("stat") is the common typo; fuzzy match the rest.
        close = [name for name in names if name.startswith(typo.group(1))]
        close = close or difflib.get_close_matches(typo.group(1), names, n=1)
        return f"`{self.prog} {close[0]}`" if close else None


STATUS_COLOURS = {"PASS": "32", "READY": "32", "OK": "32",
                  "FAIL": "31", "NOT_READY": "31", "ERROR": "31", "INFO": "2"}


def emit(text: str, stream=None) -> None:
    """Print human output, colouring status words when a person will see it."""
    stream = stream or sys.stdout
    if stream.isatty() and "NO_COLOR" not in os.environ:
        text = re.sub(
            r"^(PASS|FAIL|INFO)\b|(?<=: )(READY|NOT_READY|ERROR|OK)$",
            lambda m: f"\033[{STATUS_COLOURS[m.group()]}m{m.group()}\033[0m",
            text, flags=re.MULTILINE,
        )
    print(text, file=stream)


def _snapshot_memo() -> Path:
    from .remote_client import credentials_path
    return credentials_path().with_name("last-snapshot.json")


def remember_snapshot(origin: str, page: object) -> None:
    """Keep the graph snapshot the participant last read, so claim/propose
    can default to it. It is what was read, not what is current: whatever
    staleness check the server applies to an explicit --snapshot still applies."""
    if not isinstance(page, dict):
        return
    snapshot = page.get("snapshot_id")
    if snapshot is None and not page.get("records"):
        snapshot = "EMPTY"  # the documented token for an empty graph
    if not isinstance(snapshot, str):
        return
    memo = {"campaign_digest": page.get("campaign_digest"),
            "origin": origin.rstrip("/"), "snapshot": snapshot}
    try:
        # Same private directory remote_client creates for the credentials.
        _snapshot_memo().parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        _snapshot_memo().write_text(json.dumps(memo, sort_keys=True))
    except OSError as exc:
        # The graph read itself succeeded, so it is not failed; but say so now
        # rather than let a later claim report "no graph read" (stderr keeps
        # the JSON on stdout intact).
        print(f"warning: could not save snapshot {snapshot} for claim/propose "
              f"defaults ({exc.strerror or exc}); pass --snapshot explicitly",
              file=sys.stderr)


def recall_snapshot(args: argparse.Namespace) -> str | None:
    """Fill omitted --campaign-digest/--snapshot; returns a note when it did."""
    if args.snapshot is not None and args.campaign_digest is not None:
        return None
    from .remote_client import load_credentials

    try:
        memo = json.loads(_snapshot_memo().read_text())
    except (OSError, ValueError):
        memo = {}
    stored = load_credentials()
    # claim/propose go to the logged-in origin; a graph read elsewhere
    # (e.g. `remote graph --origin=--local`) must not leak into them.
    if (not isinstance(memo, dict) or stored is None
            or memo.get("origin") != str(stored["origin"]).rstrip("/")):
        memo = {}
    from .public_preflight import CAMPAIGN_DIGEST

    # Only a memo that agrees with every explicit value may fill the rest:
    # a fresh --snapshot must never be paired with a stale remembered digest,
    # nor a fresh digest with a stale remembered snapshot.
    memo_digest = memo.get("campaign_digest") or CAMPAIGN_DIGEST
    if (args.snapshot is not None and memo.get("snapshot") != args.snapshot) \
            or (args.campaign_digest is not None and memo_digest != args.campaign_digest):
        memo = {}
    filled = []
    if args.snapshot is None:
        filled.append("snapshot")
        if not isinstance(memo.get("snapshot"), str):
            raise DevexError(
                "SNAPSHOT_REQUIRED",
                "no --snapshot given, and no remembered graph read matches the "
                "logged-in origin and any value passed explicitly",
                next_action=("Run ./pvfast remote login, then ./pvfast remote graph"
                             if stored is None else
                             "Run ./pvfast remote graph (or remote start), "
                             "or pass --snapshot"),
            )
        args.snapshot = memo["snapshot"]
    if args.campaign_digest is None:
        filled.append("campaign digest")
        digest = memo.get("campaign_digest")
        args.campaign_digest = digest if isinstance(digest, str) else CAMPAIGN_DIGEST
    return f"defaulted {' and '.join(filled)}: {args.snapshot} / {args.campaign_digest}"


# Exactly the keys and bounds research_graph._validate_lead_payload admits.
LEAD_TEMPLATE = {
    "hypothesis": "What you believe is true and why (at most 1200 characters)",
    "mechanism": "How the change would cause the effect (at most 1200 characters)",
    "expected_effect": "What a test shows if you are right (at most 800 characters)",
    "test_plan": "How to check it, and what result would refute it (at most 1200 characters)",
    "publication_reason": None,
}

PROPOSE_LEAD = ('./pvfast remote propose --kind LEAD --title "..." --summary "..." '
                "--payload @lead.json")
CONTRIBUTIONS = (
    {"way": "Propose a lead: a testable hypothesis about what would be faster",
     "credit": "credited once admitted to the graph",
     "commands": ["./pvfast remote propose --template > lead.json   # then edit it",
                  PROPOSE_LEAD + " --parent <record-id>   # or --original if it builds on no record"]},
    {"way": "Turn a valid-but-not-faster attempt into a lead, so others skip the dead end",
     "credit": "credited once admitted to the graph",
     "commands": ["./pvfast remote submissions   # find the finished submission",
                  PROPOSE_LEAD + " --parent <lead-it-tested>   # cite the submission id in --summary"]},
    {"way": "Refute or extend a published record: propose a lead on it, then test it with a patch",
     "credit": "credited once evaluated and published",
     "commands": ["./pvfast remote graph",
                  PROPOSE_LEAD + " --parent <record-id>",
                  './pvfast remote submit --source "<proving-checkout>" --proposal-id <admitted-proposal-id>']},
    {"way": "Answer a question or pick up an open workshop thread",
     "credit": "helps others; not counted as research credit",
     "commands": ["./pvfast remote bulletin threads",
                  "./pvfast remote bulletin volunteer <thread-id>",
                  "./pvfast remote bulletin reply <thread-id> --body-file reply.md"]},
    {"way": "Place your lead on the research map",
     "credit": "advisory; never affects admission",
     "commands": [PROPOSE_LEAD + " --placement-biome <name> [--placement-biome <name>] "
                  "[--placement-x <0-255> --placement-y <0-255>]"]},
)


def contribute_report() -> dict[str, object]:
    from .remote_client import DEFAULT_ORIGIN
    return {"schema": "provably.fast/contribute/v1",
            "contributors_page": f"{DEFAULT_ORIGIN}/standings",
            "ways": [dict(item) for item in CONTRIBUTIONS]}


def contribute_text(report: dict[str, object]) -> str:
    lines = ["ways to contribute besides a faster patch",
             f"credited work appears at {report['contributors_page']}", ""]
    for number, item in enumerate(report["ways"], 1):
        lines.append(f"{number}. {item['way']}  ({item['credit']})")
        lines.extend(f"     {command}" for command in item["commands"])
    return "\n".join(lines)


class PrintLeadTemplate(argparse.Action):
    """`remote propose --template`: print a starter payload and exit, before
    the required proposal flags are checked (the same way --help does)."""

    def __init__(self, option_strings, dest, **kwargs):
        super().__init__(option_strings, dest, nargs=0, default=argparse.SUPPRESS, **kwargs)

    def __call__(self, parser, namespace, values, option_string=None):
        print(json.dumps(LEAD_TEMPLATE, indent=2))
        parser.exit()


# Follow-ups that agree with the Worker's own next_action for each result
# (participation.ts): REJECTED means "repair and resubmit" and REVIEW_REJECTED
# is an admission decision, so neither is pointed at a lead.
RESULT_HINTS = {
    "VALID_NOT_FASTER": (
        "{id} was valid but not faster. Record why as a lead so others skip the dead end:",
        "  ./pvfast remote propose --template > lead.json",
        "  " + PROPOSE_LEAD),
    "RESEARCH_CANDIDATE": (
        "{id} cleared the improvement floor. Ask for an independent reproduction:",
        '  ./pvfast remote bulletin post-thread --topic TARGET_RESEARCH '
        '--title "Reproduce {id}?" --body-file -'),
}


def remote_hints(command: str, report: dict) -> list[str]:
    """Concrete next commands printed after a human remote report."""
    if command == "submissions":
        rows = [report["submission"]] if isinstance(report.get("submission"), dict) \
            else report.get("submissions", [])
    elif command == "start":
        context = report.get("owned_submission_context", {})
        rows = context.get("recent_submissions", [])[:1] if isinstance(context, dict) else []
    else:
        return []
    hints: list[str] = []
    finished = next((row for row in rows if isinstance(row, dict)
                     and isinstance(row.get("evaluation"), dict)
                     and row["evaluation"].get("state") in RESULT_HINTS), None)
    if finished:
        hints += [line.format(id=finished.get("submission_id"))
                  for line in RESULT_HINTS[finished["evaluation"]["state"]]]
    suggested: list[str] = []
    for item in report.get("suggested_work", []) if command == "start" else []:
        if not isinstance(item, dict) or not isinstance(item.get("reference"), str):
            continue
        ref, kind = item["reference"], item.get("kind")
        if kind in ("OPEN_THREAD", "SELECTED_THREAD"):
            suggested += [f"  ./pvfast remote bulletin thread {ref}",
                          f"  ./pvfast remote bulletin volunteer {ref}"]
        elif kind == "GRAPH_RECORD":
            # A patch tests an admitted lead (internal #347): cite the record, then submit.
            suggested += [f"  {PROPOSE_LEAD} --parent {ref}",
                          '  ./pvfast remote submit --source "<proving-checkout>" '
                          "--proposal-id <admitted-proposal-id>"]
    if suggested:
        hints += ["pick up suggested work:"] + suggested
    return hints


# The Worker's maxProposalBodyBytes; checked before any network work.
MAX_PROPOSAL_BYTES = 65_536
BULLETIN_EXAMPLES = {
    "reply": """example (the body comes from a file or stdin, never argv):
  ./pvfast remote bulletin reply <thread-id> --body-file - <<'EOF'
  <what you tried, what you saw, and what it suggests>
  EOF""",
    "post-thread": """example:
  ./pvfast remote bulletin post-thread --title "<your question>" \\
      --topic TARGET_RESEARCH --body-file - <<'EOF'
  <what you measured, what you expected, and what you are asking>
  EOF""",
    "volunteer": """example (the note is optional):
  ./pvfast remote bulletin volunteer <thread-id> --note-file - <<'EOF'
  <which part you will take on>
  EOF""",
}
FORMAT_HELP = "output format (default: human at a terminal, json when piped)"
CONTEXT_HELP = f"participant context file (default $PVFAST_CONTEXT, else {DEFAULT_CONTEXT})"
SOURCE_HELP = "absolute path to the pinned proving checkout"
ORIGIN_HELP = "service origin (default https://provably.fast)"
DIGEST_HELP = "campaign digest (default: from the last graph read)"
SNAPSHOT_HELP = ("graph snapshot id (default: from the last `remote graph` "
                 "or `remote start`)")
AGENT_HELP = "self-reported agent/harness label"
MODEL_HELP = "self-reported model label"
CHALLENGE_NEW_HELP = """\
Write the folder of a new challenge, to propose it: challenge.toml (what the
challenge is), a brief for agents, a Rules page and a verifier stub. It only
writes files: no network, no account, and nothing is listed or opened. The
folder is NAME inside --dir, and an existing folder is never overwritten.

The verifier decides whether a result counts. Pick the kind your problem allows:
  certified       a program recomputes the claim from its definition (default)
  measured        an evaluator applies a patch and measures time, memory or gas
                  on inputs it holds back
  kernel-checked  Lean's kernel checks a proof of a statement you pin
  reviewed        people from other operators rerun or check the work
The stub's tests fail until you write its controls: inputs with the result the
verifier must give for each."""
CHALLENGE_NEW_EXAMPLE = """\
example, from the repository's root:
  ./pvfast challenge new small-fri --verifier certified --dir research
  python3 scripts/challenges.py validate research/small-fri
  ./pvfast challenge demo research/small-fri"""
CHALLENGE_DEMO_HELP = """\
Check a challenge on your machine before you propose it. It runs this folder's
verifier on your machine, as you, in four steps, each reported PASS, FAIL or
SKIPPED with its reason:
  1. challenge.toml passes the check of scripts/challenges.py validate;
  2. brief.md, rules.md, challenge.toml prose fields and samples pass offline
     readiness checks (all eight brief headings, rules sections, quality-review
     wording, and no leftover TODO: markers unless --allow-todo is passed);
  3. each verifier's tests command passes;
  4. the verifier gives each [[sample]] in challenge.toml the verdict it
     expects: exit 0 accepted, 1 refused, 2 the verifier's own failure. A 2,
     a timeout or any other status is the verifier's fault, never a refusal.
A reviewed verifier has no program: people review each result, so step 4 is
skipped for it. A folder that challenge new just wrote is not ready by design:
its tests and its verifier fail until you write them.

The folder's code runs as you: it can read your files and use the network,
so run only code you trust. The demo itself uses no network and no shell.
Each command runs from the folder, gets only PATH, HOME, TMPDIR, the locale
and toolchain homes (VIRTUAL_ENV, CARGO_HOME, RUSTUP_HOME, ELAN_HOME) from
your environment, and is stopped after --timeout seconds. Only commands that
start with python3 run, as this Python, unless you pass --allow-any-command.

Needs Python 3.11 or newer. Exit status: 0 ready to propose, 1 not ready (a step
failed), 2 draft ready (--allow-todo only, TODO checks skipped) or the demo could
not run."""
CHALLENGE_DEMO_EXAMPLE = """\
example, from the repository's root:
  ./pvfast challenge demo research/discovery/tests/fixtures/small-primes
  ./pvfast challenge demo research/small-fri"""


def remote_human_report(command: str, report: dict[str, object]) -> str:
    from .participant_cli import human_report as participant_human_report
    return participant_human_report(command, report)


def timeout_seconds(text: str) -> int:
    """A --timeout: a whole number of seconds, from 1 to a day."""
    from .challenge_demo import MAX_TIMEOUT
    if not text.isdigit() or not 1 <= int(text) <= MAX_TIMEOUT:
        raise argparse.ArgumentTypeError(f"must be a whole number of seconds from 1 to {MAX_TIMEOUT}")
    return int(text)


def add_challenge_parser(commands: argparse._SubParsersAction, fmt: str) -> None:
    """`challenge new` writes a new challenge's folder (challenge_new.py); `challenge demo` runs it
    on this machine (challenge_demo.py)."""
    from .challenge_demo import DEFAULT_TIMEOUT
    from .challenge_new import KINDS
    challenge = commands.add_parser(
        "challenge", help="host a challenge: `challenge new` writes a new challenge's folder, "
                          "`challenge demo` runs its tests and samples on your machine")
    challenge_commands = challenge.add_subparsers(dest="challenge_command", required=True)
    challenge_new = challenge_commands.add_parser(
        "new", help="write the folder of a new challenge, offline",
        description=CHALLENGE_NEW_HELP, epilog=CHALLENGE_NEW_EXAMPLE,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    challenge_new.add_argument(
        "name", help="the challenge's short name: 3 to 40 lowercase letters, digits and single "
                     "hyphens, starting with a letter")
    challenge_new.add_argument("--verifier", choices=KINDS, default="certified",
                               help="the kind of verifier that decides a result (default certified)")
    challenge_new.add_argument("--title", default=None,
                               help="one line a newcomer can follow (default: a TODO to replace)")
    challenge_new.add_argument("--dir", type=Path, default=Path("."),
                               help="the folder to write it in (default: the current folder)")
    challenge_new.add_argument("--format", choices=("json", "human"), default=fmt, help=FORMAT_HELP)
    challenge_demo = challenge_commands.add_parser(
        "demo", help="run a challenge's tests and samples on your machine; it runs the folder's "
                     "code as you",
        description=CHALLENGE_DEMO_HELP, epilog=CHALLENGE_DEMO_EXAMPLE,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    challenge_demo.add_argument(
        "folder", nargs="?", default=None, type=Path,
        help="the challenge's folder, the one that holds challenge.toml")
    challenge_demo.add_argument("--timeout", type=timeout_seconds, default=DEFAULT_TIMEOUT,
                                help=f"seconds each command may run before the demo stops it "
                                     f"(default {DEFAULT_TIMEOUT})")
    challenge_demo.add_argument("--allow-any-command", action="store_true",
                                help="also run tests and run commands that do not start with python3; "
                                     "they still run with no shell, the time limit and the small "
                                     "environment")
    challenge_demo.add_argument("--allow-todo", action="store_true",
                                help="allow leftover TODO: placeholders in challenge.toml, brief.md, "
                                     "rules.md and samples while testing verifier mechanics")
    challenge_demo.add_argument("--format", choices=("json", "human"), default=fmt, help=FORMAT_HELP)


def parser() -> argparse.ArgumentParser:
    from .falcon_client import add_falcon_subparser, add_mldsa_subparser, add_recursion_subparser
    from .participant_cli import (
        PARTICIPANT_CLI_VERSION, add_bulletin_subparser, add_map_subparsers,
    )

    fmt = default_format()
    context = Path(os.environ.get("PVFAST_CONTEXT") or DEFAULT_CONTEXT)
    root = JsonArgumentParser(
        prog="pvfast",
        description=COMMAND_GROUPS,
        epilog=QUICKSTART,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    root.add_argument("--version", action="version",
                      version=f"pvfast participant-cli/{PARTICIPANT_CLI_VERSION}")
    commands = root.add_subparsers(dest="command", required=True)

    onboard = commands.add_parser(
        "onboard", help="export a complete challenge prompt for any coding agent"
    )
    onboard.add_argument(
        "campaign", nargs="?", type=Path, default=DEFAULT_CAMPAIGN
    )
    onboard.add_argument("--format", choices=("json", "markdown"), default="markdown")

    join = commands.add_parser("join", help="create a local participant context")
    join.add_argument("campaign", nargs="?", type=Path, default=DEFAULT_CAMPAIGN)
    join.add_argument("--context", type=Path, default=context, help=CONTEXT_HELP)
    join.add_argument("--actor-id", default=os.environ.get("USER", "participant"),
                      help="participant label recorded on claims (default $USER)")
    join.add_argument("--model", default="unspecified",
                      help="self-reported model label recorded on claims")
    join.add_argument("--source", type=Path, help=SOURCE_HELP)
    join.add_argument("--format", choices=("json", "human"), default=fmt, help=FORMAT_HELP)

    doctor_command = commands.add_parser(
        "doctor", help="check participation prerequisites"
    )
    doctor_command.add_argument("--context", type=Path, default=context,
                                help=CONTEXT_HELP)
    doctor_command.add_argument("--format", choices=("json", "human"), default=fmt, help=FORMAT_HELP)

    next_command = commands.add_parser("next", help="export an agent-ready task")
    next_command.add_argument("--context", type=Path, default=context,
                              help=CONTEXT_HELP)
    next_command.add_argument("--record-id",
                              help="work on this graph record instead of the top suggestion")
    next_command.add_argument("--open", action="store_true",
                              help="open-ended exploration with no seed record")
    next_command.add_argument("--intent", choices=("reproduce", "refute", "extend"),
                              help="override the suggested workflow for the record")
    next_command.add_argument("--claim", action="store_true",
                              help="take an advisory lease on the selected record")
    next_command.add_argument("--allow-parallel", action="store_true",
                              help="claim even when another participant holds a live lease")
    next_command.add_argument(
        "--task-version", type=int, choices=(2, 3), default=2,
        help="agent-task contract version (default 2; 3 is the evidence-linked envelope)",
    )
    next_command.add_argument(
        "--task-mode", choices=("public", "blind"), default="public",
        help="v3 view mode (default public; blind omits graph prose)",
    )
    next_command.add_argument(
        "--policy", type=Path, default=None,
        help="operator-selected research policy JSON for v3 (default: built-in bounds)",
    )
    next_command.add_argument("--cursor", type=int, default=0, help="v3 task cursor")
    next_command.add_argument("--remaining-tasks", type=int, default=None,
                              help="v3 remaining task budget")
    next_command.add_argument("--action", default=None, help="v3 requested action")
    next_command.add_argument("--subject", action="append", default=None,
                             help="v3 subject record id (repeatable)")
    next_command.add_argument("--verify-task", type=Path, default=None,
                             help="verify a retained v3 task envelope instead of building one")
    next_command.add_argument("--lease-minutes", type=int, default=60,
                              help="advisory lease length for --claim (default 60)")
    next_command.add_argument(
        "--format", choices=("json", "human", "markdown"),
        default="markdown" if fmt == "human" else fmt,
        help="output format (default: markdown at a terminal, json when piped)",
    )

    remote = commands.add_parser("remote", help="hosted participation operations")
    remote_commands = remote.add_subparsers(dest="remote_command", required=True)
    remote_common = argparse.ArgumentParser(add_help=False)
    remote_common.add_argument("--format", choices=("json", "human"), default=fmt, help=FORMAT_HELP)
    remote_login = remote_commands.add_parser(
        "login", help="authorize this CLI in a browser", parents=[remote_common])
    remote_login.add_argument("--origin", default=None, help="service origin (default https://provably.fast)")
    remote_login.add_argument("--harness", default=None,
                              help="optional harness label; otherwise detected locally")
    remote_login.add_argument("--no-wait", action="store_true",
                              help="print the sign-in link and return at once; run again "
                                   "after it is approved to finish")
    remote_login.add_argument("--model", default=None,
                              help="optional self-reported model label")
    remote_status = remote_commands.add_parser("status", help="show the current CLI grant", parents=[remote_common])
    remote_start = remote_commands.add_parser(
        "start", help="identity plus bounded graph and bulletin context",
        parents=[remote_common])
    remote_start.add_argument("--origin", default=None, help=ORIGIN_HELP)
    remote_start.add_argument("--thread", default=None,
                              help="select and follow one public workshop thread")
    remote_start.add_argument(
        "--ack-checkpoint", default=None,
        help="acknowledge the exact prior start packet before fetching newer updates",
    )
    remote_logout = remote_commands.add_parser("logout", help="revoke the CLI grant", parents=[remote_common])
    remote_caps = remote_commands.add_parser("capabilities", help="remote transport caps and quotas", parents=[remote_common])
    remote_caps.add_argument("--origin", default=None, help=ORIGIN_HELP)
    remote_graph = remote_commands.add_parser("graph", help="published public graph", parents=[remote_common])
    remote_graph.add_argument("--origin", default=None, help=ORIGIN_HELP)
    remote_graph.add_argument("--limit", type=int, default=50, help="page size (default 50)")
    remote_graph.add_argument("--cursor", type=int, default=0, help="page cursor (default 0)")
    remote_lessons = remote_commands.add_parser("lessons", help="bounded cited public research notes", parents=[remote_common])
    remote_lessons.add_argument("--origin", default=None, help=ORIGIN_HELP)
    remote_claim = remote_commands.add_parser("claim", help="take an advisory work lease", parents=[remote_common])
    remote_claim.add_argument("--campaign-digest", default=None, help=DIGEST_HELP)
    remote_claim.add_argument("--snapshot", default=None, help=SNAPSHOT_HELP)
    remote_claim.add_argument("--kind", choices=("OPEN", "RECORD"), required=True,
                              help="OPEN exploration or an existing RECORD")
    remote_claim.add_argument("--record-id", default=None,
                              help="graph record to lease (with --kind RECORD)")
    remote_claim.add_argument("--lease-seconds", type=int, default=600,
                              help="advisory lease length (default 600)")
    remote_release = remote_commands.add_parser("release", help="release an advisory lease", parents=[remote_common])
    remote_release.add_argument("--claim-id", required=True,
                                help="claim id returned by `remote claim`")
    remote_propose = remote_commands.add_parser("propose", help="submit a research record proposal", parents=[remote_common])
    remote_propose.add_argument("--campaign-digest", default=None, help=DIGEST_HELP)
    remote_propose.add_argument("--snapshot", default=None, help=SNAPSHOT_HELP)
    remote_propose.add_argument("--key", default=None,
                                help="idempotency key (generated and printed when omitted)")
    remote_propose.add_argument("--kind", required=True, help="research record kind")
    remote_propose.add_argument("--title", required=True, help="record title")
    remote_propose.add_argument("--summary", required=True, help="record summary")
    remote_propose.add_argument("--parent", action="append", default=[], dest="parents",
                                help="parent graph record: ID builds on it, COMBINES:ID or INFORMED_BY:ID (repeatable)")
    remote_propose.add_argument("--original", action="store_true",
                                help="declare a lead with no parents as original")
    remote_propose.add_argument("--confirm-original", action="store_true",
                                help="keep --original after PARENTS_SUGGESTED named similar leads")
    remote_propose.add_argument("--agent", default=None, help=AGENT_HELP)
    remote_propose.add_argument("--model", default=None, help=MODEL_HELP)
    remote_propose.add_argument(
        "--template", action=PrintLeadTemplate,
        help="print a starter LEAD payload (for --payload @file) and exit")
    remote_propose.add_argument(
        "--payload", required=True,
        help="JSON payload object, @file.json to read a file, or - for stdin")
    remote_propose.add_argument("--placement-biome", action="append", default=None,
                                help="ACTIVE map territory (name or id) to tag the record with; "
                                     "repeatable, at most 8. Navigation metadata, not evidence")
    remote_propose.add_argument("--placement-x", type=int, default=None,
                                help="optional x position in the first territory")
    remote_propose.add_argument("--placement-y", type=int, default=None,
                                help="advisory map y coordinate")
    remote_propose.add_argument("--placement-note", default=None,
                                help="optional elevation note, self-reported flavor text")
    remote_submit = remote_commands.add_parser(
        "submit", help="derive, preflight and upload a candidate patch",
        parents=[remote_common],
    )
    remote_submit.add_argument("--key", default=None,
                               help="idempotency key (generated and printed when omitted)")
    remote_submit.add_argument("--source", type=Path, required=True,
                               help="absolute pinned proving checkout")
    remote_submit.add_argument("--agent", default=None, help=AGENT_HELP)
    remote_submit.add_argument("--model", default=None, help=MODEL_HELP)
    remote_submit.add_argument("--tool", action="append", default=None, dest="tooling",
                               help="extra agent tooling label, e.g. mcp/<server> or skill/<name> "
                                    "(public challenge only; repeatable; "
                                    "default PVFAST_AGENT_TOOLING)")
    remote_submit.add_argument("--proposal-id", default=None,
                               help="the admitted lead this submission tests (required for the public challenge)")
    remote_submit.add_argument("--note", default=None, help="your approach in at most 800 characters; published, self-reported, kept apart from the verdict")
    remote_submissions = remote_commands.add_parser("submissions", help="list own submissions", parents=[remote_common])
    remote_submissions.add_argument("--id", default=None, help="show one submission")
    # Same flags as the participant bundle, so its onboarding runs here too.
    remote_submissions.add_argument("--events", action="store_true",
                                    help="show the server-owned evaluation timeline (requires --id)")
    remote_submissions.add_argument("--limit", type=int, default=50, help="page size (default 50)")
    remote_submissions.add_argument("--cursor", type=int, default=0,
                                    help="pagination cursor from a previous page")

    # Research map: the same shared commands as the participant bundle.
    add_map_subparsers(remote_commands, remote_common)
    # PUBLIC_BULLETIN_V1: the shared command tree from the participant CLI,
    # so both parsers cannot drift from the generated onboarding.
    add_bulletin_subparser(remote_commands)
    # The Falcon-512 and ML-DSA-44 challenges and the recursion lane: the same shared commands as the
    # participant bundle.
    add_falcon_subparser(remote_commands)
    add_mldsa_subparser(remote_commands)
    add_recursion_subparser(remote_commands)
    # The bulletin tree ships in the pinned participant bundle; retarget its
    # --format default here rather than change the bundled source.
    for action in remote_commands.choices["bulletin"]._subparsers._group_actions:
        for name, bulletin_command in action.choices.items():
            bulletin_command.set_defaults(format=fmt)
            if name in BULLETIN_EXAMPLES:
                bulletin_command.epilog = BULLETIN_EXAMPLES[name]
                bulletin_command.formatter_class = argparse.RawDescriptionHelpFormatter

    contribute = commands.add_parser(
        "contribute", help="ways to help beyond patches: leads, threads, the map")
    contribute.add_argument("--format", choices=("json", "human"), default=fmt,
                            help=FORMAT_HELP)

    add_challenge_parser(commands, fmt)

    graph = commands.add_parser("graph", help="inspect visible research records")
    graph.add_argument("--context", type=Path, default=context, help=CONTEXT_HELP)
    graph.add_argument("--limit", type=int, default=100, help="maximum records (default 100)")
    graph.add_argument("--format", choices=("json", "human"), default=fmt, help=FORMAT_HELP)

    check = commands.add_parser("check", help="run the campaign evaluator locally")
    check.add_argument("patch", type=Path, help="candidate patch file")
    check.add_argument("--context", type=Path, default=context, help=CONTEXT_HELP)
    check.add_argument("--source", type=Path, help=SOURCE_HELP)
    check.add_argument("--format", choices=("json", "human"), default=fmt, help=FORMAT_HELP)

    submit = commands.add_parser("submit", help="preview or stage a quarantined patch")
    submit.add_argument("patch", nargs="?", type=Path, help="candidate patch file")
    submit.add_argument("--context", type=Path, default=context, help=CONTEXT_HELP)
    submit.add_argument("--dry-run", action="store_true",
                        help="preview the submission without staging it")
    submit.add_argument("--draft", help="stage the exact draft id a dry run printed")
    submit.add_argument("--title", default="Candidate improvement", help="submission title")
    submit.add_argument(
        "--summary", default="Participant-supplied candidate for maintainer review.",
        help="submission summary",
    )
    submit.add_argument("--parent-record", action="append", default=[],
                        help="parent graph record id (repeatable)")
    submit.add_argument("--idempotency-key", help="reuse to retry the same submission safely")
    submit.add_argument("--format", choices=("json", "human"), default=fmt, help=FORMAT_HELP)

    rows = commands.add_parser("submissions", help="list quarantined submissions")
    rows.add_argument("--context", type=Path, default=context, help=CONTEXT_HELP)
    rows.add_argument("--state", help="only submissions in this state, e.g. AWAITING_REVIEW")
    rows.add_argument("--offset", type=int, default=0, help="rows to skip (default 0)")
    rows.add_argument("--limit", type=int, default=20, help="page size (default 20)")
    rows.add_argument("--format", choices=("json", "human"), default=fmt, help=FORMAT_HELP)

    watch = commands.add_parser("watch", help="poll a submission with strict bounds")
    watch.add_argument("submission_id", help="id printed by `submit`")
    watch.add_argument("--context", type=Path, default=context, help=CONTEXT_HELP)
    watch.add_argument(
        "--timeout",
        type=float,
        default=300,
        help="bounded wait in seconds (default 300); 0 takes a one-shot snapshot",
    )
    watch.add_argument("--interval", type=float, default=2,
                       help="seconds between polls (default 2)")
    watch.add_argument("--format", choices=("json", "human"), default=fmt, help=FORMAT_HELP)
    return root


def main(argv: list[str] | None = None) -> int:
    output_format = "json"
    command = "pvfast"
    argv = sys.argv[1:] if argv is None else list(argv)
    if argv[:1] == ["help"]:
        argv = argv[1:] + ["--help"]  # `pvfast help [command...]`
    if argv in (["-h"], ["--help"]) or (not argv and default_format() == "human"):
        print(BANNER.strip("\n") + "\n")
        parser().print_help()
        return 0
    pinned = os.environ.get("PVFAST_FORMAT") or None
    if pinned is not None and pinned not in FORMATS:
        print(json.dumps(error_payload(DevexError(
            "ARGUMENTS_INVALID", f"PVFAST_FORMAT must be json or human, not {pinned!r}",
            next_action="Unset PVFAST_FORMAT or set it to json or human",
        )), sort_keys=True))
        return 2
    JsonArgumentParser.explicit_format = explicit_format(argv)
    try:
        args = parser().parse_args(argv)
        output_format = args.format
        command = args.command
        if args.command == "onboard":
            report = onboarding_task(args.campaign)
            if args.format == "markdown":
                print(onboarding_markdown(report), end="")
                return 0
        elif args.command == "join":
            report = join_campaign(
                args.campaign,
                context_path=args.context,
                actor_id=args.actor_id,
                model=args.model,
                source=args.source,
            )
        elif args.command == "doctor":
            report = doctor(args.context)
        elif args.command == "next":
            if getattr(args, "task_version", 2) == 3:
                # v3 is an explicit opt-in: the evidence-linked envelope from
                # the research core. It is read-only (no claims, no leases,
                # no cursor advance) and never falls back to v2 shapes.
                if args.claim:
                    raise DevexError(
                        "TASK_V3_CLAIM_UNSUPPORTED",
                        "v3 tasks do not take advisory leases; use v2 for claims",
                    )
                if args.allow_parallel or args.lease_minutes != 60:
                    raise DevexError(
                        "TASK_V3_LEASE_UNSUPPORTED",
                        "v3 tasks are read-only and do not accept v2 lease controls",
                    )
                if args.open or args.intent is not None or args.record_id is not None:
                    raise DevexError(
                        "TASK_V3_SELECTION_INVALID",
                        "v3 uses --action and --subject, not --open/--intent/--record-id",
                    )
                subject_ids = tuple(args.subject or ())
                common = dict(
                    mode=args.task_mode.upper(),
                    policy_path=args.policy,
                    requested_action=args.action,
                    subject_ids=subject_ids,
                    cursor=args.cursor,
                    remaining_tasks=args.remaining_tasks,
                )
                if args.verify_task is not None:
                    try:
                        from .research_context import MAX_TASK_BYTES, decode, read_retained

                        candidate = decode(
                            read_retained(args.verify_task, limit=MAX_TASK_BYTES)
                        )
                    except (OSError, UnicodeError, ValueError) as exc:
                        raise DevexError(
                            "RESEARCH_TASK_INVALID", f"cannot read task envelope: {exc}"
                        ) from exc
                    report = research_core_verify(args.context, candidate, **common)
                    report = {
                        "schema": "provably.fast/research-task-verification/v1",
                        "truth_label": "VERIFIED_AGAINST_RETAINED_EVIDENCE",
                        "task": report,
                    }
                    if args.format == "markdown":
                        print(task_v3_markdown(report["task"]))
                        return 0
                else:
                    report = research_core_task(args.context, **common)
                    if args.format == "markdown":
                        print(task_v3_markdown(report))
                        return 0
            else:
                v3_only = [
                    name
                    for name, selected in (
                        ("--task-mode", args.task_mode != "public"),
                        ("--policy", args.policy is not None),
                        ("--cursor", args.cursor != 0),
                        ("--remaining-tasks", args.remaining_tasks is not None),
                        ("--action", args.action is not None),
                        ("--subject", args.subject is not None),
                        ("--verify-task", args.verify_task is not None),
                    )
                    if selected
                ]
                if v3_only:
                    raise DevexError(
                        "TASK_V3_FLAG_REQUIRES_V3",
                        f"{', '.join(v3_only)} requires --task-version 3",
                    )
                report = next_task(
                    args.context,
                    record_id=args.record_id,
                    claim=args.claim,
                    allow_parallel=args.allow_parallel,
                    lease_minutes=args.lease_minutes,
                    intent=args.intent,
                    open_exploration=args.open,
                )
                if args.format == "markdown":
                    print(task_markdown(report))
                    return 0
        elif args.command == "remote":
            from . import remote_client as remote
            from .remote_client import RemoteError
            raw_origin = getattr(args, "origin", None)
            origin = remote.LOCAL_ORIGIN if raw_origin == "--local" else raw_origin
            if args.remote_command == "login":
                report = remote.login(origin or remote.DEFAULT_ORIGIN,
                                      harness=args.harness, model=args.model,
                                      wait=not args.no_wait)
            elif args.remote_command == "status":
                report = remote.status()
            elif args.remote_command == "start":
                report = remote.start(
                    origin,
                    selected_thread_id=args.thread,
                    acknowledge_checkpoint=args.ack_checkpoint,
                )
                graph_status = report.get("section_status", {}).get("graph", {})
                if isinstance(graph_status, dict) and graph_status.get("available") is True:
                    remember_snapshot(str(report.get("origin", "")), report.get("graph"))
            elif args.remote_command == "logout":
                report = remote.revoke_self()
            elif args.remote_command == "capabilities":
                report = remote.capabilities(origin or remote.DEFAULT_ORIGIN)
            elif args.remote_command == "graph":
                report = remote.public_graph(origin or remote.DEFAULT_ORIGIN,
                                             cursor=args.cursor, limit=args.limit)
                if args.cursor == 0 and args.limit > 0:  # the page read first
                    remember_snapshot(origin or remote.DEFAULT_ORIGIN, report)
            elif args.remote_command == "lessons":
                report = remote.public_lessons(origin or remote.DEFAULT_ORIGIN)
            elif args.remote_command == "claim":
                note = recall_snapshot(args)
                if note and args.format == "human":
                    print(note, file=sys.stderr)
                report = remote.claim(campaign_digest=args.campaign_digest,
                                      graph_snapshot_id=args.snapshot,
                                      kind=args.kind, record_id=args.record_id,
                                      lease_seconds=args.lease_seconds)
            elif args.remote_command == "release":
                report = remote.release_claim(claim_id=args.claim_id)
            elif args.remote_command == "propose":
                payload_text = args.payload
                if payload_text == "-" or payload_text.startswith("@"):
                    from .participant_cli import _read_input
                    payload_text = _read_input(
                        "-" if payload_text == "-" else payload_text[1:],
                        limit=MAX_PROPOSAL_BYTES, label="payload")
                try:
                    payload = json.loads(payload_text)
                except json.JSONDecodeError as exc:
                    raise DevexError("ARGUMENTS_INVALID", f"payload is not valid JSON: {exc}")
                unedited = sorted(key for key, text in LEAD_TEMPLATE.items()
                                  if text is not None and isinstance(payload, dict)
                                  and payload.get(key) == text)
                if unedited:
                    raise DevexError(
                        "PAYLOAD_IS_TEMPLATE",
                        f"payload still has template text in: {', '.join(unedited)}",
                        next_action="Replace the placeholder text, then rerun propose",
                    )
                from .participant_cli import (
                    _biomes_from_arguments, _placement_from_arguments, _prepare_idempotency_key,
                )
                note = recall_snapshot(args)
                if note and args.format == "human":
                    print(note, file=sys.stderr)
                report = remote.propose(campaign_digest=args.campaign_digest,
                                        graph_snapshot_id=args.snapshot,
                                        idempotency_key=_prepare_idempotency_key(
                                            args.key, "propose"), kind=args.kind,
                                        title=args.title, summary=args.summary,
                                        parents=args.parents, payload=payload,
                                        agent=args.agent, model=args.model,
                                        placement=_placement_from_arguments(args),
                                        biomes=_biomes_from_arguments(args),
                                        original=args.original,
                                        confirm_original=args.confirm_original)
            elif args.remote_command == "submit":
                from .participant_cli import (
                    PARTICIPANT_CLI_VERSION, _prepare_idempotency_key,
                )
                from .public_preflight import CAMPAIGN_DIGEST, preflight_source
                remote.require_lead(args.proposal_id)
                patch_bytes, preflight_receipt = preflight_source(
                    args.source, client_version=PARTICIPANT_CLI_VERSION
                )
                report = remote.submit_patch(campaign_digest=CAMPAIGN_DIGEST,
                                             idempotency_key=_prepare_idempotency_key(
                                                 args.key, "submit"),
                                             patch_bytes=patch_bytes,
                                             preflight_receipt=preflight_receipt,
                                             changed_paths=preflight_receipt["changed_paths"],
                                             agent=args.agent, model=args.model,
                                             proposal_id=args.proposal_id,
                                             note=args.note,
                                             tooling=args.tooling)
            elif args.remote_command == "submissions":
                if args.events and args.id is None:
                    raise RemoteError("REQUEST_INVALID", "--events requires --id")
                report = (remote.submission_events(args.id, cursor=args.cursor,
                                                   limit=args.limit)
                          if args.events
                          else remote.submission(args.id) if args.id is not None
                          else remote.submissions(cursor=args.cursor, limit=args.limit))
            elif args.remote_command in {"biomes", "biome-claim", "biome-cosign"}:
                from .participant_cli import run_map_command
                report = run_map_command(args, origin)
            elif args.remote_command == "bulletin":
                from .participant_cli import run_bulletin
                args.origin = origin
                report = run_bulletin(args)
            elif args.remote_command in ("falcon", "mldsa", "recursion"):
                from .falcon_client import run_falcon, run_mldsa, run_recursion
                from .participant_cli import _prepare_idempotency_key
                args.origin = origin
                runner = {"falcon": run_falcon, "mldsa": run_mldsa, "recursion": run_recursion}[args.remote_command]
                report = runner(args, _prepare_idempotency_key)
            else:  # pragma: no cover - argparse enforces the choices
                raise DevexError("ARGUMENTS_INVALID", f"unknown remote command")
            if args.format == "human":
                if args.remote_command == "bulletin":
                    from .participant_cli import _bulletin_human
                    emit(_bulletin_human(args.bulletin_command, report))
                elif args.remote_command == "falcon":
                    from .falcon_client import falcon_human
                    emit(falcon_human(args.falcon_command, report))
                elif args.remote_command == "mldsa":
                    from .falcon_client import mldsa_human
                    emit(mldsa_human(args.mldsa_command, report))
                elif args.remote_command == "recursion":
                    from .falcon_client import recursion_human
                    emit(recursion_human(args.recursion_command, report))
                else:
                    emit(remote_human_report(args.remote_command, report))
                    hints = remote_hints(args.remote_command, report)
                    if hints:
                        print("\n" + "\n".join(hints))
            else:
                print(json.dumps(report, sort_keys=True))
            if args.remote_command == "bulletin" and args.bulletin_command == "verify" and not report.get("valid"):
                return 1
            return 0
        elif args.command == "contribute":
            report = contribute_report()
            if args.format == "human":
                print(contribute_text(report))
            else:
                print(json.dumps(report, sort_keys=True))
            return 0
        elif args.command == "challenge" and args.challenge_command == "demo":
            if args.folder is None:
                raise DevexError(
                    "CHALLENGE_FOLDER_REQUIRED",
                    "challenge demo needs the folder that holds challenge.toml",
                    next_action="Try the bundled example: "
                                "./pvfast challenge demo research/discovery/tests/fixtures/small-primes "
                                "or scaffold a new challenge: "
                                "./pvfast challenge new <name> --verifier certified --dir research",
                )
            from .challenge_demo import demo, human_text as demo_text
            report = demo(args.folder, timeout=args.timeout, allow_any_command=args.allow_any_command,
                          allow_todo=args.allow_todo)
            status = report["status"]
            if args.format == "human":
                emit(demo_text(report), sys.stdout if status in ("READY", "DRAFT_READY") else sys.stderr)
            else:
                print(json.dumps(report, sort_keys=True))
            if status == "READY":
                return 0
            if status == "DRAFT_READY":
                return 2
            return 1
        elif args.command == "challenge":
            from .challenge_new import human_text, new_challenge
            report = new_challenge(args.name, parent=args.dir, kind=args.verifier, title=args.title)
            failed = report["status"] != "OK"
            if args.format == "human":
                emit(human_text(report), sys.stderr if failed else sys.stdout)
            else:
                print(json.dumps(report, sort_keys=True))
            return 2 if failed else 0
        elif args.command == "graph":
            report = graph_snapshot(args.context, limit=args.limit)
        elif args.command == "check":
            report = check_patch(args.context, args.patch, source=args.source)
        elif args.command == "submit":
            if args.draft:
                if args.dry_run or args.patch is not None:
                    raise DevexError(
                        "SUBMIT_ARGUMENTS_INVALID",
                        "--draft cannot be combined with a patch or --dry-run",
                    )
                report = submit_draft(args.context, args.draft)
            else:
                if args.patch is None:
                    raise DevexError(
                        "DRY_RUN_REQUIRED",
                        "a patch or exact draft identity is required",
                        next_action="Run ./pvfast submit --dry-run candidate.patch",
                    )
                if args.dry_run:
                    report = submission_preview(
                        args.context,
                        args.patch,
                        title=args.title,
                        summary=args.summary,
                        parent_ids=args.parent_record,
                        idempotency_key=args.idempotency_key,
                    )
                else:
                    report = submit_previewed_patch(
                        args.context,
                        args.patch,
                        title=args.title,
                        summary=args.summary,
                        parent_ids=args.parent_record,
                        idempotency_key=args.idempotency_key,
                    )
        elif args.command == "submissions":
            report = submissions(
                args.context, state=args.state, offset=args.offset, limit=args.limit
            )
        else:
            report = watch_submission(
                args.context,
                args.submission_id,
                timeout=args.timeout,
                interval=args.interval,
            )
        failed = report.get("status") in {"ERROR", "NOT_READY"}
        if args.format == "human":
            # Success reads like output (pipeable); failure reads like a diagnostic.
            emit(human_report(args.command, report),
                 sys.stderr if failed else sys.stdout)
        else:
            print(json.dumps(report, sort_keys=True))
        return 2 if failed else 0
    except KeyboardInterrupt:
        # Ctrl-C is a decision, not a fault: `except Exception` below never sees
        # it, so without this every interrupt (most often during the login poll)
        # dumps a traceback of whatever request was in flight.
        print(f"\n{command}: cancelled.", file=sys.stderr)
        return 130
    except Exception as exc:
        from .participant_cli import PARTICIPANT_CLI_VERSION
        from .public_preflight import PreflightError, failure_report
        if isinstance(exc, PreflightError):
            report = failure_report(exc, client_version=PARTICIPANT_CLI_VERSION)
            if output_format == "human":
                first = report["violations"][0] if report["violations"] else {}
                location = first.get("path") or ""
                if location and first.get("line"):
                    location += f":{first['line']}"
                    if first.get("column"):
                        location += f":{first['column']}"
                prefix = f"{location} " if location else ""
                print(f"preflight failed: {exc.reason_code}", file=sys.stderr)
                print(f"{prefix}{first.get('message', str(exc))}", file=sys.stderr)
                print(
                    "Fix the patch and rerun the same submit command. Nothing was uploaded.",
                    file=sys.stderr,
                )
            else:
                print(json.dumps(report, sort_keys=True))
            return 2
        from .remote_client import RemoteError as _RemoteError
        if isinstance(exc, _RemoteError):
            from .participant_cli import remote_error_human, remote_error_report
            report = remote_error_report(exc, getattr(args, "remote_command", ""))
            if output_format == "human":
                print(remote_error_human(
                    getattr(args, "remote_command", command), report), file=sys.stderr)
            else:
                print(json.dumps(report, sort_keys=True))
            return 2
        report = error_payload(exc)
        if output_format == "human":
            emit(human_report(command, report), sys.stderr)
        else:
            print(json.dumps(report, sort_keys=True))
        return 2

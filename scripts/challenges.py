#!/usr/bin/env python3
"""Check challenge.toml files and build the challenge registry from them (rfcs/0003-challenge-toml.md).

  python3 scripts/challenges.py validate PATH [PATH ...]  check challenge.toml files, or their folders
  python3 scripts/challenges.py build                     write the registry entries and the site rows
  python3 scripts/challenges.py build --check             fail if the committed files differ

build reads every research/*/challenge.toml. For each open or closed challenge it writes the entry in
research/discovery/site/data/campaigns.json, then writes services/auth/src/sites.json from the whole
registry. Entries that no challenge.toml describes yet stay as they are. A proposed challenge is
checked and left out of the registry until it opens.

Standard library only. Python 3.11 or newer, for tomllib."""
from __future__ import annotations

import sys

if sys.version_info < (3, 11):
    sys.exit("scripts/challenges.py needs Python 3.11 or newer: it reads TOML with tomllib")

import argparse  # noqa: E402
import datetime  # noqa: E402
import difflib  # noqa: E402
import json  # noqa: E402
import re  # noqa: E402
import shlex  # noqa: E402
import tomllib  # noqa: E402
from pathlib import Path  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
CHALLENGES = "research/*/challenge.toml"
SITE_DATA = Path("research/discovery/site/data")
CAMPAIGNS = SITE_DATA / "campaigns.json"
SITES = Path("services/auth/src/sites.json")
# The topics the bulletin opens threads in: createThread() refuses any other. Read from the one line
# of bulletin.ts that lists them, so this script and the Worker keep a single list.
BULLETIN = Path("services/auth/src/bulletin.ts")
THREAD_TOPICS = re.compile(r"^export const THREAD_TOPICS: readonly string\[\] = \[([^\]]*)\];$", re.MULTILINE)

# Verifier kinds, and the name the registry's rules.verified_by gives each.
KINDS = {"measured": "EVALUATOR", "certified": "CERTIFIER", "kernel-checked": "KERNEL",
         "reviewed": "OUTSIDE_REVIEW"}
STATUSES = ("proposed", "open", "closed")
CREDIT = ("record", "break", "built", "ledger")
SHARED_TOPICS = ("TARGET_RESEARCH", "PLATFORM")

ID = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,78}[a-z0-9])?")
SITE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.provably\.fast")
TOPIC = re.compile(r"[A-Z][A-Z0-9_]{0,31}")
HEX64 = re.compile(r"[0-9a-f]{64}")
VERSION = re.compile(r"[0-9]{1,3}(?:\.[0-9]{1,3}){0,2}")  # ASCII digits only, as the sites' check reads them
ACTOR = re.compile(r"participant_[0-9a-f]{12}")
AGENT = re.compile(r"[a-z0-9-]{1,40}")
# Where the sites read a brief and a Rules page today (presentation.js checks the same names).
BRIEF_NAME = re.compile(r"[a-z0-9-]{1,60}\.md")
RULES_PAGE = re.compile(r"rules/[a-z0-9-]{1,40}\.md")

TOP_KEYS = ("format", "challenge", "brief", "rules", "verifier", "held_out", "keeper", "sample")
CHALLENGE_KEYS = ("id", "title", "status", "opened", "closed", "site", "topic", "graph_digest",
                  "host", "files", "record_file", "note")
RULES_KEYS = ("file", "version", "effective", "record", "verified_by", "credit", "weekly_points",
              "daily_jobs", "daily_posts", "changes")
# tests is a command run from the challenge's folder, the one that holds challenge.toml, offline.
# run, from the same folder, runs the verifier on one submission: INPUT marks where its file goes.
VERIFIER_KEYS = ("kind", "path", "tests", "run", "config")
INPUT = "{input}"
# The kinds whose verifier is a program. A reviewed verifier is people, so it has no run command.
PROGRAM_KINDS = ("measured", "certified", "kernel-checked")
# A sample is a submission in the challenge's folder and the verdict its verifier must give.
# pvfast challenge demo runs them; the registry never reads them.
SAMPLE_KEYS = ("file", "expect", "verifier")
EXPECTS = ("accepted", "refused")
# The limits of the site's own check, validateCampaignHistory in presentation.js, which rejects
# the whole registry when one entry breaks one: the longest text for each field, the largest whole
# number JavaScript holds exactly (Number.MAX_SAFE_INTEGER), the most rule changes and the most
# entries.
LIMITS = {"title": 120, "note": 400, "host": 80, "files": 160, "record": 600, "summary": 300}
MAX_COUNT = 2**53 - 1
MAX_CHANGES = 64
MAX_CAMPAIGNS = 20

TEXT, COUNT, DATE = "text", "count", "date"
EXPECTED = {TEXT: "a string that is not empty", COUNT: f"a whole number from 1 to {MAX_COUNT}",
            DATE: "a date such as 2026-12-09, written without quotes"}


def is_date(found: object) -> bool:
    """A calendar date. TOML's timestamps are datetimes, which Python counts as dates too."""
    return isinstance(found, datetime.date) and not isinstance(found, datetime.datetime)


def value(table: dict, key: str, kind: str, where: str, problems: list[str], required: bool = True):
    """table[key] if it has the expected kind, else None with a problem recorded."""
    if key not in table:
        if required:
            problems.append(f"{where} {key} is required")
        return None
    found = table[key]
    good = {TEXT: isinstance(found, str) and found.strip() != "",
            COUNT: isinstance(found, int) and not isinstance(found, bool) and 0 < found <= MAX_COUNT,
            DATE: is_date(found)}[kind]
    if not good:
        problems.append(f"{where} {key} must be {EXPECTED[kind]}")
        return None
    # The sites count UTF-16 units (JavaScript's length), so an emoji counts as two.
    if kind == TEXT and key in LIMITS and len(found.encode("utf-16-le")) // 2 > LIMITS[key]:
        problems.append(f"{where} {key} is longer than {LIMITS[key]} characters")
    return found


def pattern(table: dict, key: str, rule: re.Pattern, words: str, where: str, problems: list[str],
            required: bool = True):
    found = value(table, key, TEXT, where, problems, required)
    if found is not None and not rule.fullmatch(found):
        problems.append(f"{where} {key} must be {words}")
    return found


def existing(folder: Path, table: dict, key: str, where: str, problems: list[str],
             required: bool = True, may_be_folder: bool = False, *, inside: bool = False) -> Path | None:
    """The file table[key] names, relative to challenge.toml, if it exists. A folder passes only
    where the field may name one, a verifier's path: the brief, the rules text, a config and a
    generator are read as files. With `inside`, the file must also be in the challenge's folder
    once every '..' and link is followed: a sample is handed to the verifier, so it may not name a
    file elsewhere on the machine."""
    name = value(table, key, TEXT, where, problems, required)
    if name is None:
        return None
    if Path(name).is_absolute():
        problems.append(f"{where} {key} must be a path relative to challenge.toml, not {name}")
        return None
    target = folder / name
    if inside:
        try:
            resolved = target.resolve()
        except (OSError, RuntimeError) as exc:  # a loop of links: RuntimeError before Python 3.13
            problems.append(f"{where} {key} {name} cannot be followed to a file: {exc}")
            return None
        if not resolved.is_relative_to(folder.resolve()):
            problems.append(f"{where} {key} {name} must be inside the folder that holds challenge.toml")
            return None
    if not target.exists():
        problems.append(f"{where} {key} {name} does not exist")
        return None
    if not may_be_folder and not target.is_file():
        problems.append(f"{where} {key} {name} must be a file, not a folder")
        return None
    return target


def table_of(data: dict, key: str, where: str, problems: list[str], required: bool = True) -> dict:
    if key not in data:
        if required:
            problems.append(f"{where} is required")
        return {}
    if not isinstance(data[key], dict):
        problems.append(f"{where} must be a table")
        return {}
    return data[key]


def unknown(table: dict, keys: tuple[str, ...], where: str, problems: list[str]) -> None:
    problems.extend(f"{where} has an unknown field {key!r}" for key in table if key not in keys)


def check_verifiers(data: dict, folder: Path, problems: list[str]) -> list[str]:
    """The kinds of the [[verifier]] tables, each checked."""
    verifiers = data.get("verifier")
    if verifiers is None:
        problems.append("[[verifier]] is required: every challenge has at least one verifier")
        return []
    if not isinstance(verifiers, list) or not verifiers or not all(isinstance(item, dict) for item in verifiers):
        problems.append("verifier must be one or more [[verifier]] tables")
        return []
    kinds = []
    for number, verifier in enumerate(verifiers, 1):
        where = f"[[verifier]] {number}"
        unknown(verifier, VERIFIER_KEYS, where, problems)
        kind = value(verifier, "kind", TEXT, where, problems)
        if kind is not None and kind not in KINDS:
            problems.append(f"{where} kind {kind!r} is not one of {', '.join(KINDS)}")
        elif kind is not None:
            kinds.append(kind)
        existing(folder, verifier, "path", where, problems, may_be_folder=True)
        value(verifier, "tests", TEXT, where, problems)
        check_run(verifier, kind, where, problems)
        existing(folder, verifier, "config", where, problems, required=False)
    runs = [verifier.get("kind") for verifier in verifiers if "run" in verifier]
    problems.extend(f"only one [[verifier]] of kind {kind!r} may have a run command: a [[sample]] "
                    "names the verifier that runs it by kind"
                    for kind in sorted({kind for kind in runs if isinstance(kind, str) and runs.count(kind) > 1}))
    return kinds


def check_run(verifier: dict, kind: str | None, where: str, problems: list[str]) -> None:
    """A verifier's optional run command: a program's, split into words as a shell would without
    running one, with INPUT where the submission's file goes."""
    run = value(verifier, "run", TEXT, where, problems, required=False)
    if run is None:
        return
    if kind == "reviewed":
        problems.append(f"{where} run is only for a verifier that is a program: people review a "
                        "reviewed challenge's results")
    if INPUT not in run:
        problems.append(f"{where} run must hold {INPUT} where the submission's file goes")
    try:
        shlex.split(run)
    except ValueError as exc:
        problems.append(f"{where} run cannot be split into words: {exc}")


def sample_verifier(sample: dict, verifiers: list) -> tuple[int | None, str | None]:
    """The index in `verifiers` of the [[verifier]] that runs `sample`: the one with a run command
    whose kind the sample names, or the only one with a run command. Else None and why."""
    runnable = [index for index, verifier in enumerate(verifiers)
                if isinstance(verifier, dict) and "run" in verifier]
    kind = sample.get("verifier")
    if kind is None:
        if len(runnable) == 1:
            return runnable[0], None
        if not runnable:
            return None, "needs a [[verifier]] with a run command to run it"
        return None, ("verifier is required: more than one [[verifier]] has a run command, so name "
                      "the kind of the one that runs this sample")
    named = [index for index in runnable if verifiers[index].get("kind") == kind]
    if len(named) == 1:
        return named[0], None
    if not named:
        return None, f"verifier {kind!r} names no [[verifier]] with a run command"
    return None, f"verifier {kind!r} names {len(named)} [[verifier]] tables with a run command"


def check_samples(data: dict, folder: Path, problems: list[str]) -> None:
    """The [[sample]] tables: each names a file inside the challenge's folder, the verdict the
    verifier must give it, and, when it is not the only one, the verifier that runs it."""
    samples = data.get("sample")
    if samples is None:
        return
    if not isinstance(samples, list) or not samples or not all(isinstance(item, dict) for item in samples):
        problems.append("sample must be one or more [[sample]] tables")
        return
    verifiers = data.get("verifier") if isinstance(data.get("verifier"), list) else []
    for number, sample in enumerate(samples, 1):
        where = f"[[sample]] {number}"
        unknown(sample, SAMPLE_KEYS, where, problems)
        existing(folder, sample, "file", where, problems, inside=True)
        expect = value(sample, "expect", TEXT, where, problems)
        if expect is not None and expect not in EXPECTS:
            problems.append(f"{where} expect must be {' or '.join(EXPECTS)}")
        if "verifier" in sample and value(sample, "verifier", TEXT, where, problems) is None:
            continue
        _, problem = sample_verifier(sample, verifiers)
        if problem is not None:
            problems.append(f"{where} {problem}")


def check_challenge(challenge: dict, measured: bool, problems: list[str]) -> None:
    where = "[challenge]"
    unknown(challenge, CHALLENGE_KEYS, where, problems)
    pattern(challenge, "id", ID, "lowercase letters, digits and '-', at most 80 characters", where, problems)
    value(challenge, "title", TEXT, where, problems)
    status = value(challenge, "status", TEXT, where, problems)
    if status is not None and status not in STATUSES:
        problems.append(f"{where} status must be one of {', '.join(STATUSES)}")
    listed = status in ("open", "closed")
    value(challenge, "opened", DATE, where, problems, required=listed)
    if status == "closed":
        value(challenge, "closed", DATE, where, problems)
    elif "closed" in challenge:
        problems.append(f"{where} closed is only for a challenge whose status is closed")
    # A listed challenge has a board of its own: a site, a bulletin topic and a research graph.
    # The site is one name under provably.fast: sites.json, built from it, is the list of origins
    # the API Worker accepts browser POSTs from and returns sign-ins to (services/auth/src/sites.ts),
    # and the session cookie is set for provably.fast. Any other host would be trusted the same way.
    pattern(challenge, "site", SITE, "one name under provably.fast, such as name.provably.fast", where,
            problems, listed)
    topic = pattern(challenge, "topic", TOPIC, "capital letters, digits and '_', such as FALCON", where,
                    problems, listed)
    # The API Worker sends the shared board's topics to the site with no topic of its own
    # (siteForTopic in sites.ts); a challenge that took one would take that board's threads.
    if topic in SHARED_TOPICS:
        problems.append(f"{where} topic {topic} belongs to the shared board; a challenge takes its own")
    pattern(challenge, "graph_digest", HEX64, "64 hex digits", where, problems, listed)
    for key in ("host", "files"):
        if measured:
            value(challenge, key, TEXT, where, problems)
        elif key in challenge:
            problems.append(f"{where} {key} is only for a challenge with a measured verifier")
    value(challenge, "record_file", TEXT, where, problems, required=False)
    value(challenge, "note", TEXT, where, problems)


def check_credit(rules: dict, where: str, problems: list[str]) -> None:
    credit = table_of(rules, "credit", f"{where} credit", problems)
    shares = []
    for key, share in credit.items():
        if key not in CREDIT:
            problems.append(f"{where} credit has an unknown kind {key!r}: use {', '.join(CREDIT)}")
        elif isinstance(share, bool) or not isinstance(share, (int, float)) or not 0 < share <= 1:
            problems.append(f"{where} credit {key} must be a share above 0 and at most 1")
        else:
            shares.append(share)
    if rules.get("credit") == {}:
        problems.append(f"{where} credit needs one share or more: use {', '.join(CREDIT)}")
    elif len(shares) == len(credit) and abs(sum(shares) - 1) > 1e-9:
        problems.append(f"{where} credit shares must add up to 1")


def check_changes(rules: dict, where: str, problems: list[str]) -> None:
    changes = rules.get("changes")
    if not isinstance(changes, list) or not changes or not all(isinstance(item, dict) for item in changes):
        problems.append(f"{where} needs one or more [[rules.changes]], newest first")
        return
    if len(changes) > MAX_CHANGES:
        problems.append(f"{where} has {len(changes)} [[rules.changes]]; the sites read at most {MAX_CHANGES}")
    for number, change in enumerate(changes, 1):
        at = f"[[rules.changes]] {number}"
        unknown(change, ("version", "effective", "summary"), at, problems)
        pattern(change, "version", VERSION, "a version such as 1 or 1.2", at, problems)
        value(change, "effective", DATE, at, problems)
        value(change, "summary", TEXT, at, problems)
    newest = changes[0]
    if (newest.get("version"), newest.get("effective")) != (rules.get("version"), rules.get("effective")):
        problems.append(f"{where} the first [[rules.changes]] must be the version in force and its date")
    dates = [change.get("effective") for change in changes]
    if all(map(is_date, dates)) and dates != sorted(dates, reverse=True):
        problems.append(f"{where} changes must be newest first")
    versions = [change.get("version") for change in changes]
    if len(set(map(str, versions))) != len(versions):
        problems.append(f"{where} each version appears once in changes")


def check_rules(data: dict, folder: Path, kinds: list[str], problems: list[str]) -> None:
    where = "[rules]"
    rules = table_of(data, "rules", where, problems)
    if not isinstance(data.get("rules"), dict):
        return  # missing or not a table, said above; an empty [rules] goes on to name each field
    unknown(rules, RULES_KEYS, where, problems)
    existing(folder, rules, "file", where, problems)
    pattern(rules, "version", VERSION, "a version such as 1 or 1.2", where, problems)
    value(rules, "effective", DATE, where, problems)
    value(rules, "record", TEXT, where, problems)
    deciders = rules.get("verified_by")
    if not isinstance(deciders, list) or not deciders or not all(isinstance(kind, str) for kind in deciders):
        problems.append(f"{where} verified_by must list the verifier kinds that decide the record")
    else:
        if len(set(deciders)) != len(deciders):
            problems.append(f"{where} verified_by names a kind twice")
        problems.extend(f"{where} verified_by names {kind!r}, which no [[verifier]] has"
                        for kind in deciders if kind not in kinds)
    check_credit(rules, where, problems)
    value(rules, "weekly_points", COUNT, where, problems)
    value(rules, "daily_jobs", COUNT, where, problems, required=False)
    value(rules, "daily_posts", COUNT, where, problems)
    check_changes(rules, where, problems)


def check_held_out(data: dict, folder: Path, measured: bool, problems: list[str]) -> None:
    where = "[held_out]"
    held_out = table_of(data, "held_out", where, problems, required=False)
    if "held_out" not in data:
        return
    if not measured:
        problems.append(f"{where} needs a measured verifier: only a measured verifier holds inputs back")
    unknown(held_out, ("generator", "size", "sha256"), where, problems)
    existing(folder, held_out, "generator", where, problems)
    value(held_out, "size", COUNT, where, problems)
    pattern(held_out, "sha256", HEX64, "64 hex digits (0-9, a-f), as the verifier reports hidden_set_sha256",
            where, problems, required=False)


def check(data: dict, folder: Path) -> list[str]:
    """Every problem with one parsed challenge.toml whose folder is `folder`."""
    problems: list[str] = []
    unknown(data, TOP_KEYS, "the file", problems)
    if type(data.get("format")) is not int or data["format"] != 1:  # true and 1.0 equal 1 in Python
        problems.append("format = 1 is required: it is the only version of this file so far")
    kinds = check_verifiers(data, folder, problems)
    check_samples(data, folder, problems)
    measured = "measured" in kinds
    check_challenge(table_of(data, "challenge", "[challenge]", problems), measured, problems)
    brief = table_of(data, "brief", "[brief]", problems)
    unknown(brief, ("file",), "[brief]", problems)
    existing(folder, brief, "file", "[brief]", problems)
    check_rules(data, folder, kinds, problems)
    check_held_out(data, folder, measured, problems)
    keeper = table_of(data, "keeper", "[keeper]", problems, required=False)
    if "keeper" in data:
        unknown(keeper, ("actor", "agent"), "[keeper]", problems)
        pattern(keeper, "actor", ACTOR, "participant_ and 12 hex digits", "[keeper]", problems)
        pattern(keeper, "agent", AGENT, "lowercase letters, digits and '-'", "[keeper]", problems)
    return problems


def shown(path: Path, root: Path = ROOT) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return str(path)


def load(path: Path, root: Path = ROOT) -> tuple[dict, list[str]]:
    """A challenge.toml, parsed and checked; each problem names the file."""
    name = shown(path, root)
    try:
        data = tomllib.loads(path.read_text("utf-8"))
    except FileNotFoundError:
        return {}, [f"{name}: no such file"]
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        return {}, [f"{name}: cannot read it as TOML: {exc}"]
    return data, [f"{name}: {problem}" for problem in check(data, path.parent)]


def thread_topics(root: Path) -> set[str] | None:
    """The topics in THREAD_TOPICS of the bulletin's source; None unless the list is one line of
    quoted topics, so a changed format fails the build instead of passing an empty list."""
    try:
        lines = THREAD_TOPICS.findall((root / BULLETIN).read_text("utf-8"))
    except (OSError, UnicodeDecodeError):
        return None
    items = [item.strip() for item in lines[0].split(",")] if len(lines) == 1 else []
    if not items or not all(re.fullmatch(r'"[A-Z][A-Z0-9_]{0,31}"', item) for item in items):
        return None
    return {item.strip('"') for item in items}


def site_name(path: Path, root: Path, rule: re.Pattern) -> str | None:
    """The name the registry gives a file under SITE_DATA, if it is where the sites read it."""
    try:
        name = path.resolve().relative_to((root / SITE_DATA).resolve()).as_posix()
    except ValueError:
        return None
    return name if rule.fullmatch(name) else None


def registry_entry(data: dict, path: Path, root: Path, topics: set[str] | None) -> tuple[dict | None, list[str]]:
    """The campaigns.json entry of a checked challenge.toml; None while it is proposed. `topics` are
    the bulletin's (thread_topics)."""
    challenge, rules = data["challenge"], data["rules"]
    if challenge["status"] == "proposed":
        return None, []
    folder, name = path.parent, shown(path, root)
    brief = site_name(folder / data["brief"]["file"], root, BRIEF_NAME)
    page = site_name(folder / rules["file"], root, RULES_PAGE)
    problems = []
    if brief is None:
        problems.append(f"{name}: [brief] file must be in {SITE_DATA.as_posix()}/, named like "
                        "name-agent.md: the sites read briefs there until the public layout moves")
    if page is None:
        problems.append(f"{name}: [rules] file must be in {SITE_DATA.as_posix()}/rules/, named like "
                        "name.md: the Rules pages are built from there")
    if topics is None:
        problems.append(f"{name}: cannot read the bulletin's topics from {BULLETIN.as_posix()}: the build "
                        "looks for one line 'export const THREAD_TOPICS: readonly string[] = [...];'")
    elif challenge["topic"] not in topics:
        problems.append(f"{name}: [challenge] topic {challenge['topic']} is not in THREAD_TOPICS of "
                        f"{BULLETIN.as_posix()}, so the bulletin would refuse its threads: register the "
                        "topic first (docs/CHALLENGE_SITES.md, \"Opening a new challenge site\", step 2)")
    if problems:
        return None, problems
    measured = any(verifier["kind"] == "measured" for verifier in data["verifier"])
    entry: dict = {"campaign_id": challenge["id"]}
    if not measured:
        entry["kind"] = "MATHEMATICS"  # what the registry calls a challenge with no evaluator
    entry |= {"title": challenge["title"], "status": challenge["status"].upper(),
              "opened": challenge["opened"].isoformat(),
              "closed": challenge["closed"].isoformat() if "closed" in challenge else None,
              "site": challenge["site"], "topic": challenge["topic"],
              "graph_digest": challenge["graph_digest"], "brief": brief}
    if measured:
        entry |= {"host": challenge["host"], "files": challenge["files"]}
    if "record_file" in challenge:
        entry["record"] = challenge["record_file"]
    entry["note"] = challenge["note"]
    if "keeper" in data:
        entry["house"] = {"actor": data["keeper"]["actor"], "agent": data["keeper"]["agent"]}
    if challenge["status"] == "open":  # the registry keeps the rules of open challenges only
        entry["rules"] = {
            "version": rules["version"], "effective": rules["effective"].isoformat(),
            "record": rules["record"], "verified_by": [KINDS[kind] for kind in rules["verified_by"]],
            "credit": dict(rules["credit"]), "weekly_points": rules["weekly_points"],
            "daily_jobs": rules.get("daily_jobs"), "daily_posts": rules["daily_posts"], "page": page,
            "changes": [{"version": change["version"], "effective": change["effective"].isoformat(),
                         "summary": change["summary"]} for change in rules["changes"]],
        }
    return entry, []


def sites_text(registry: dict) -> str:
    """services/auth/src/sites.json: the API Worker's copy of every site entry, one row per line."""
    rows = []
    for entry in registry["campaigns"]:
        if "site" in entry:
            fields = [(key, entry[key]) for key in ("campaign_id", "site", "topic", "title") if key in entry]
            pairs = ", ".join(f"{json.dumps(key)}: {json.dumps(field)}" for key, field in fields)
            rows.append(f"    {{ {pairs} }}")
    return '{\n  "sites": [\n' + ",\n".join(rows) + "\n  ]\n}\n"


def board_clashes(campaigns: list[dict], described: dict[str, str]) -> list[str]:
    """Two registry rows on one topic or one site. A thread's topic leads to one site, and a site's
    Worker serves one campaign (services/auth/src/sites.ts), so each belongs to one board. Only the
    shared board's rows, which name no topic (the Stwo campaigns), share a site."""
    def named(ident: str) -> str:
        return f"{ident} ({described.get(ident, 'kept by hand in campaigns.json')})"
    problems = []
    topics: dict[str, str] = {}
    sites: dict[str, list[dict]] = {}
    for entry in campaigns:
        if "site" not in entry:
            continue
        sites.setdefault(entry["site"], []).append(entry)
        topic = entry.get("topic")
        if topic is not None and topic in topics:
            problems.append(f"topic {topic} is claimed by {named(topics[topic])} and {named(entry['campaign_id'])}: "
                            "a topic belongs to one board")
        elif topic is not None:
            topics[topic] = entry["campaign_id"]
    for site, rows in sites.items():
        if len(rows) > 1 and any("topic" in row for row in rows):
            problems.append(f"site {site} is claimed by {' and '.join(named(row['campaign_id']) for row in rows)}: "
                            "a site serves one board, and only the shared board's rows share one")
    return problems


def render(root: Path, registry_text: str) -> tuple[dict[Path, str], list[str], list[str]]:
    """What build writes, given campaigns.json as it is: the two files' text, the ids the
    challenge.toml files describe, and every problem found (no text when there is one)."""
    problems: list[str] = []
    entries: dict[str, tuple[str, dict]] = {}
    topics = thread_topics(root)
    for path in sorted(root.glob(CHALLENGES)):
        data, found = load(path, root)
        if not found:
            entry, found = registry_entry(data, path, root, topics)
            ident = data["challenge"]["id"]
            if ident in entries:
                found.append(f"{shown(path, root)}: id {ident} is also in {entries[ident][0]}")
            entries[ident] = (shown(path, root), entry)
        problems += found
    if problems:
        return {}, sorted(entries), problems
    registry = json.loads(registry_text)
    campaigns = {entry["campaign_id"]: entry for entry in registry["campaigns"]}
    # A described challenge is written from its file alone: one set back to proposed leaves the registry.
    for ident, (_, entry) in entries.items():
        campaigns.pop(ident, None)
        if entry is not None:
            campaigns[ident] = entry
    registry["campaigns"] = sorted(campaigns.values(), key=lambda entry: entry["campaign_id"])
    problems = board_clashes(registry["campaigns"], {ident: path for ident, (path, _) in entries.items()})
    if len(campaigns) > MAX_CAMPAIGNS:
        problems.append(f"the registry would hold {len(campaigns)} challenges; the sites read at most "
                        f"{MAX_CAMPAIGNS}")
    if problems:
        return {}, sorted(entries), problems
    texts = {CAMPAIGNS: json.dumps(registry, indent=1) + "\n", SITES: sites_text(registry)}
    return texts, sorted(entries), []


def build(root: Path, check_only: bool) -> int:
    texts, _, problems = render(root, (root / CAMPAIGNS).read_text("utf-8"))
    for problem in problems:
        print(problem, file=sys.stderr)
    if problems:
        return 1
    stale = []
    for relative, text in texts.items():
        committed = (root / relative).read_text("utf-8")
        if committed == text:
            continue
        stale.append(relative.as_posix())
        if check_only:
            diff = difflib.unified_diff(committed.splitlines(True), text.splitlines(True),
                                        f"{relative} (committed)", f"{relative} (from challenge.toml)")
            sys.stderr.writelines(list(diff)[:200])
        else:
            (root / relative).write_text(text, "utf-8")
    if check_only and stale:
        print(f"{' and '.join(stale)} {'differs' if len(stale) == 1 else 'differ'} from what the "
              "challenge.toml files build: edit the challenge.toml, then run "
              "python3 scripts/challenges.py build", file=sys.stderr)
        return 1
    print(f"wrote {', '.join(stale)}" if stale else "registry entries and site rows are current")
    return 0


def validate(paths: list[Path]) -> int:
    failed = False
    for path in paths:
        target = path / "challenge.toml" if path.is_dir() else path
        data, problems = load(target)
        for problem in problems:
            print(problem, file=sys.stderr)
        if problems:
            failed = True
        elif data["challenge"]["status"] == "proposed":
            print(f"valid: {shown(target)}")
        else:
            # A listed challenge also has a place in the registry, which only build checks.
            print(f"valid: {shown(target)} (the file alone; build --check also checks its place in the registry)")
    return 1 if failed else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="challenges.py",
        description="Check challenge.toml files and build the challenge registry from them.")
    commands = parser.add_subparsers(dest="command", required=True)
    check_command = commands.add_parser("validate",
                                        help="check challenge.toml files, or folders that hold one")
    check_command.add_argument("paths", nargs="+", type=Path, metavar="PATH")
    build_command = commands.add_parser(
        "build", help="write the registry entries and site rows from every research/*/challenge.toml")
    build_command.add_argument("--check", action="store_true",
                               help="write nothing; fail if the committed files differ")
    args = parser.parse_args(argv)
    if args.command == "validate":
        return validate(args.paths)
    return build(ROOT, args.check)


if __name__ == "__main__":
    raise SystemExit(main())

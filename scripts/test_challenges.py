"""scripts/challenges.py: the challenge.toml files build the committed registry entries and site rows
byte for byte, and a file with a missing field, a missing file, an unknown verifier kind, held-out
inputs without a measured verifier or a malformed hash is refused (rfcs/0003-challenge-toml.md,
"How to test it"). A verifier's run command and the [[sample]] tables pvfast challenge demo reads
are checked too, a sample never names a file outside the challenge's folder, and neither enters
the registry."""
from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import tempfile
import tomllib
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
SCRIPT = HERE / "challenges.py"
spec = importlib.util.spec_from_file_location("challenges", SCRIPT)
challenges = importlib.util.module_from_spec(spec)
spec.loader.exec_module(challenges)

DIGEST = "1f" * 32
HASH = "ab" * 32
GOOD = f"""format = 1

[challenge]
id = "demo-v1"
title = "A challenge for these tests"
status = "open"
opened = 2026-12-01
site = "demo.provably.fast"
topic = "DEMO"
graph_digest = "{DIGEST}"
host = "a test machine, one number every run"
files = "src/ of the baseline"
note = "Only these tests read it."

[brief]
file = "../discovery/site/data/demo-agent.md"

[rules]
file = "../discovery/site/data/rules/demo.md"
version = "1"
effective = 2026-12-01
record = "The lowest number is the record."
verified_by = ["measured"]
credit = {{ record = 1 }}
weekly_points = 1000
daily_jobs = 10
daily_posts = 100

[[rules.changes]]
version = "1"
effective = 2026-12-01
summary = "The first rules."

[[verifier]]
kind = "measured"
path = "verifier"
tests = "python3 -I -S -m unittest discover -s verifier/tests -t verifier"

[held_out]
generator = "verifier/hidden.py"
size = 8
sha256 = "{HASH}"
"""
# A run command and two samples, added to GOOD's verifier.
TESTS_LINE = 'tests = "python3 -I -S -m unittest discover -s verifier/tests -t verifier"\n'
SAMPLES = (TESTS_LINE + 'run = "python3 -I verifier/score.py {input}"\n\n'
           '[[sample]]\nfile = "samples/good.patch"\nexpect = "accepted"\n\n'
           '[[sample]]\nfile = "samples/bad.patch"\nexpect = "refused"\n')
# The bulletin's topic list as services/auth/src/bulletin.ts writes it.
TOPICS_LINE = 'export const THREAD_TOPICS: readonly string[] = ["TARGET_RESEARCH", "PLATFORM", "DEMO"];\n'
REGISTRY = {"schema_version": 1, "truth_label": "CURATED_CAMPAIGN_HISTORY_NOT_EVIDENCE", "campaigns": [
    {"campaign_id": "zeta-board-v1", "title": "A board kept by hand", "status": "OPEN",
     "site": "zeta.provably.fast", "opened": "2026-10-01", "closed": None,
     "note": "Not described by a challenge.toml."}]}


class RepositoryTests(unittest.TestCase):
    def test_the_two_challenges_build_their_committed_entries_byte_for_byte(self) -> None:
        committed = (ROOT / challenges.CAMPAIGNS).read_text("utf-8")
        texts, ids, problems = challenges.render(ROOT, committed)
        self.assertEqual(problems, [])
        # Both challenges are read, so an empty glob cannot pass by building nothing.
        self.assertLessEqual({"falcon-512-gas-graph-v1", "proven-mca-graph-v1"}, set(ids))
        self.assertEqual(texts[challenges.CAMPAIGNS], committed)
        self.assertEqual(texts[challenges.SITES], (ROOT / challenges.SITES).read_text("utf-8"))

    def test_the_bulletin_topics_are_read_from_its_source(self) -> None:
        topics = challenges.thread_topics(ROOT)
        self.assertLessEqual({"TARGET_RESEARCH", "PLATFORM", "MATHEMATICS", "FALCON", "QUANTUM"}, topics)
        # Every topic in the registry is one the bulletin takes.
        registry = json.loads((ROOT / challenges.CAMPAIGNS).read_text("utf-8"))
        self.assertLessEqual({entry["topic"] for entry in registry["campaigns"] if "topic" in entry}, topics)

    def test_a_hand_edit_to_a_built_entry_is_caught(self) -> None:
        committed = (ROOT / challenges.CAMPAIGNS).read_text("utf-8")
        edited = committed.replace('"daily_posts": 400', '"daily_posts": 401', 1)
        self.assertNotEqual(edited, committed)
        texts, _, _ = challenges.render(ROOT, edited)
        self.assertEqual(texts[challenges.CAMPAIGNS], committed)


class RefusalTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        data = self.root / challenges.SITE_DATA
        (data / "rules").mkdir(parents=True)
        (data / "campaigns.json").write_text(json.dumps(REGISTRY, indent=1) + "\n")
        (data / "demo-agent.md").write_text("# Demo\n")
        (data / "rules/demo.md").write_text("## What a result must do\n")
        (self.root / challenges.SITES).parent.mkdir(parents=True)
        (self.root / challenges.BULLETIN).write_text("// the bulletin\n" + TOPICS_LINE)
        self.folder = self.root / "research/demo"
        (self.folder / "verifier").mkdir(parents=True)
        (self.folder / "verifier/hidden.py").write_text("")
        self.write(GOOD)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def write(self, text: str) -> None:
        (self.folder / "challenge.toml").write_text(text)

    def problems(self, text: str) -> list[str]:
        return challenges.check(tomllib.loads(text), self.folder)

    def assertRefused(self, text: str, words: str) -> None:
        problems = self.problems(text)
        self.assertTrue(any(words in problem for problem in problems), problems)

    def test_the_example_is_valid(self) -> None:
        self.assertEqual(self.problems(GOOD), [])

    def test_a_missing_required_field_is_refused(self) -> None:
        self.assertRefused(GOOD.replace('title = "A challenge for these tests"\n', ""),
                           "[challenge] title is required")
        self.assertRefused(GOOD.replace("weekly_points = 1000\n", ""), "[rules] weekly_points is required")
        self.assertRefused(GOOD.replace("format = 1\n", ""), "format = 1 is required")

    def test_a_file_that_does_not_exist_is_refused(self) -> None:
        self.assertRefused(GOOD.replace("demo-agent.md", "missing-agent.md"),
                           "[brief] file ../discovery/site/data/missing-agent.md does not exist")
        self.assertRefused(GOOD.replace('path = "verifier"', 'path = "nowhere"'),
                           "[[verifier]] 1 path nowhere does not exist")
        self.assertRefused(GOOD.replace("verifier/hidden.py", "verifier/gone.py"),
                           "[held_out] generator verifier/gone.py does not exist")

    def test_a_site_outside_provably_fast_and_a_shared_topic_are_refused(self) -> None:
        # sites.json feeds the API Worker's origin allowlist and its sign-in returns.
        for host in ("demo.example.com", "provably.fast.example.com", "provably.fast", "a.b.provably.fast",
                     "-demo.provably.fast", "demo.provably.fast.", "DEMO.provably.fast"):
            with self.subTest(host):
                self.assertRefused(GOOD.replace('"demo.provably.fast"', f'"{host}"'),
                                   "[challenge] site must be one name under provably.fast")
        for topic in challenges.SHARED_TOPICS:
            with self.subTest(topic):
                self.assertRefused(GOOD.replace('topic = "DEMO"', f'topic = "{topic}"'),
                                   f"[challenge] topic {topic} belongs to the shared board")
        self.assertEqual(set(challenges.SHARED_TOPICS), {"TARGET_RESEARCH", "PLATFORM"})

    def test_a_folder_where_a_file_is_read_is_refused(self) -> None:
        # Named like the file it should be, a folder would pass and then fail whatever reads it.
        data = self.root / challenges.SITE_DATA
        for folder in (data / "folder-agent.md", data / "rules/folder.md", self.folder / "verifier/folder.py"):
            folder.mkdir()
        self.assertRefused(GOOD.replace("demo-agent.md", "folder-agent.md"),
                           "[brief] file ../discovery/site/data/folder-agent.md must be a file, not a folder")
        self.assertRefused(GOOD.replace("rules/demo.md", "rules/folder.md"),
                           "[rules] file ../discovery/site/data/rules/folder.md must be a file, not a folder")
        self.assertRefused(GOOD.replace("verifier/hidden.py", "verifier/folder.py"),
                           "[held_out] generator verifier/folder.py must be a file, not a folder")
        self.assertRefused(GOOD.replace('-t verifier"', '-t verifier"\nconfig = "verifier"'),
                           "[[verifier]] 1 config verifier must be a file, not a folder")
        # A verifier's path names its folder.
        self.assertTrue((self.folder / "verifier").is_dir())
        self.assertEqual(self.problems(GOOD), [])

    def test_an_unknown_verifier_kind_is_refused(self) -> None:
        self.assertRefused(GOOD.replace('kind = "measured"', 'kind = "voted"'),
                           "kind 'voted' is not one of measured, certified, kernel-checked, reviewed")

    def test_held_out_inputs_without_a_measured_verifier_are_refused(self) -> None:
        certified = GOOD.replace('kind = "measured"', 'kind = "certified"').replace(
            'verified_by = ["measured"]', 'verified_by = ["certified"]')
        self.assertRefused(certified, "[held_out] needs a measured verifier")

    def test_a_hash_that_is_not_64_hex_digits_is_refused(self) -> None:
        for bad in ("PLACEHOLDER_64_HEX_OF_THE_SEASON_SET", "ab" * 31 + "a", "AB" * 32, "ab" * 32 + "0"):
            with self.subTest(bad):
                self.assertRefused(GOOD.replace(HASH, bad), "[held_out] sha256 must be 64 hex digits")

    def test_typos_and_quoted_dates_are_refused(self) -> None:
        # Python's \d takes any script's digits; the sites' check takes 0 to 9 only.
        self.assertRefused(GOOD.replace('version = "1"', 'version = "\u0661"'), "[rules] version must be")
        self.assertRefused(GOOD.replace("daily_posts", "daily_post"),
                           "[rules] has an unknown field 'daily_post'")
        self.assertRefused(GOOD.replace("opened = 2026-12-01", 'opened = "2026-12-01"'),
                           "[challenge] opened must be a date such as 2026-12-09, written without quotes")
        self.assertRefused(GOOD.replace("credit = { record = 1 }", "credit = { record = 0.6, built = 0.2 }"),
                           "[rules] credit shares must add up to 1")
        # The sites count a title in UTF-16 units: 60 emoji are 120 of them, past the limit with a word more.
        self.assertRefused(GOOD.replace("A challenge for these tests", "Optimize " + "\U0001F680" * 60),
                           "[challenge] title is longer than 120 characters")
        # An empty split would build a registry the site's own check rejects whole.
        self.assertRefused(GOOD.replace("credit = { record = 1 }", "credit = {}"),
                           "[rules] credit needs one share or more")
        self.assertRefused(GOOD.replace('verified_by = ["measured"]', 'verified_by = ["reviewed"]'),
                           "verified_by names 'reviewed', which no [[verifier]] has")

    def test_an_empty_table_names_the_fields_it_lacks(self) -> None:
        # Present but empty is not complete: each table still names its required fields.
        for key, words in (("challenge", "[challenge] id is required"), ("brief", "[brief] file is required"),
                           ("rules", "[rules] file is required"),
                           ("held_out", "[held_out] generator is required"),
                           ("keeper", "[keeper] actor is required"),
                           ("verifier", "verifier must be one or more [[verifier]] tables")):
            with self.subTest(key):
                data = tomllib.loads(GOOD)
                data[key] = [] if key == "verifier" else {}
                problems = challenges.check(data, self.folder)
                self.assertTrue(any(words in problem for problem in problems), problems)
        # An empty [rules] fails validate and build with the missing field, not a KeyError.
        rules = GOOD[GOOD.index("[rules]"):GOOD.index("[[verifier]]")]
        self.write(GOOD.replace(rules, "[rules]\n\n"))
        _, _, problems = challenges.render(self.root, json.dumps(REGISTRY, indent=1) + "\n")
        self.assertTrue(any("[rules] version is required" in problem for problem in problems), problems)
        done = subprocess.run([sys.executable, "-I", str(SCRIPT), "validate", str(self.folder)],
                              capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode, 1)
        self.assertIn("[rules] file is required", done.stderr)

    def test_a_timestamp_among_the_rule_dates_is_refused(self) -> None:
        # A date and a timestamp cannot be sorted together; the field is named instead of a TypeError.
        self.assertRefused(GOOD.replace("[[verifier]]", '[[rules.changes]]\nversion = "0"\n'
                                        'effective = 2026-11-01T10:00:00Z\nsummary = "A draft."\n\n[[verifier]]'),
                           "[[rules.changes]] 2 effective must be a date such as 2026-12-09")

    def test_the_limits_of_the_sites_own_check_are_kept(self) -> None:
        # presentation.js validateCampaignHistory rejects the whole registry past any of these.
        largest = challenges.MAX_COUNT
        self.assertEqual(largest, 9007199254740991)  # Number.MAX_SAFE_INTEGER
        for field in ("weekly_points = 1000", "daily_jobs = 10", "daily_posts = 100", "size = 8"):
            name = field.split(" =")[0]
            with self.subTest(name):
                self.assertNotIn(name, " ".join(self.problems(GOOD.replace(field, f"{name} = {largest}"))))
                self.assertRefused(GOOD.replace(field, f"{name} = {largest + 1}"),
                                   f"{name} must be a whole number from 1 to {largest}")

        def with_changes(count: int) -> str:
            older = "".join(f'[[rules.changes]]\nversion = "0.{n}"\neffective = 2026-12-01\nsummary = "Older."\n\n'
                            for n in range(1, count))
            return GOOD.replace("[[verifier]]", older + "[[verifier]]")
        self.assertEqual(self.problems(with_changes(challenges.MAX_CHANGES)), [])
        self.assertRefused(with_changes(challenges.MAX_CHANGES + 1),
                           "[rules] has 65 [[rules.changes]]; the sites read at most 64")

        def build_with(kept: int) -> list[str]:
            old = [{"campaign_id": f"old-{n:02}", "title": "Kept by hand", "status": "CLOSED"} for n in range(kept)]
            return challenges.render(self.root, json.dumps({**REGISTRY, "campaigns": old}))[2]
        self.assertEqual(build_with(challenges.MAX_CAMPAIGNS - 1), [])
        self.assertEqual(build_with(challenges.MAX_CAMPAIGNS),
                         ["the registry would hold 21 challenges; the sites read at most 20"])

    def test_build_lists_an_open_challenge_and_its_site_row(self) -> None:
        texts, ids, problems = challenges.render(self.root, json.dumps(REGISTRY, indent=1) + "\n")
        self.assertEqual((ids, problems), (["demo-v1"], []))
        registry = json.loads(texts[challenges.CAMPAIGNS])
        self.assertEqual([entry["campaign_id"] for entry in registry["campaigns"]],
                         ["demo-v1", "zeta-board-v1"])
        entry = registry["campaigns"][0]
        rules = entry["rules"]
        self.assertEqual((entry["status"], entry["brief"], rules["page"], rules["verified_by"]),
                         ("OPEN", "demo-agent.md", "rules/demo.md", ["EVALUATOR"]))
        self.assertNotIn("kind", entry)  # a measured challenge is not a MATHEMATICS entry
        self.assertIn('{ "campaign_id": "demo-v1", "site": "demo.provably.fast", "topic": "DEMO", '
                      '"title": "A challenge for these tests" }', texts[challenges.SITES])

    def test_build_check_fails_on_drift_and_build_writes_it(self) -> None:
        campaigns, sites = self.root / challenges.CAMPAIGNS, self.root / challenges.SITES
        sites.write_text("")
        before = campaigns.read_text("utf-8")
        with redirect_stdout(StringIO()), redirect_stderr(StringIO()) as err:
            self.assertEqual(challenges.build(self.root, True), 1)  # demo-v1 is not in the registry yet
        self.assertIn("from challenge.toml", err.getvalue())
        self.assertEqual((campaigns.read_text("utf-8"), sites.read_text("utf-8")), (before, ""))
        with redirect_stdout(StringIO()) as out:
            self.assertEqual(challenges.build(self.root, False), 0)
        self.assertIn("wrote ", out.getvalue())
        self.assertIn('"campaign_id": "demo-v1"', campaigns.read_text("utf-8"))
        self.assertIn('"campaign_id": "demo-v1"', sites.read_text("utf-8"))
        with redirect_stdout(StringIO()) as out:
            self.assertEqual(challenges.build(self.root, True), 0)
        self.assertIn("are current", out.getvalue())

    def test_format_must_be_the_integer_one(self) -> None:
        for wrong in ("true", "1.0", "2", '"1"'):
            with self.subTest(wrong):
                self.assertRefused(GOOD.replace("format = 1\n", f"format = {wrong}\n", 1), "format = 1 is required")

    def test_a_proposed_challenge_is_checked_and_not_listed(self) -> None:
        (self.folder / "brief.md").write_text("# Demo\n")
        (self.folder / "rules.md").write_text("## What a result must do\n")
        proposed = (GOOD.replace('status = "open"', 'status = "proposed"')
                    .replace("../discovery/site/data/demo-agent.md", "brief.md")
                    .replace("../discovery/site/data/rules/demo.md", "rules.md"))
        self.write(proposed)
        texts, ids, problems = challenges.render(self.root, json.dumps(REGISTRY, indent=1) + "\n")
        self.assertEqual((ids, problems), (["demo-v1"], []))
        self.assertEqual(json.loads(texts[challenges.CAMPAIGNS]), REGISTRY)
        # Listed once and then set back to proposed, it leaves the registry.
        listed = {**REGISTRY, "campaigns": [*REGISTRY["campaigns"], {"campaign_id": "demo-v1", "status": "OPEN"}]}
        texts, _, problems = challenges.render(self.root, json.dumps(listed, indent=1) + "\n")
        self.assertEqual((problems, json.loads(texts[challenges.CAMPAIGNS])), ([], REGISTRY))
        # Opened with its brief still in its own folder, it is refused: the sites could not serve it.
        self.write(proposed.replace('status = "proposed"', 'status = "open"'))
        _, _, problems = challenges.render(self.root, json.dumps(REGISTRY, indent=1) + "\n")
        self.assertTrue(any("[brief] file must be in research/discovery/site/data/" in problem
                            for problem in problems), problems)

    def test_two_files_with_one_id_are_refused(self) -> None:
        twin = self.root / "research/twin"
        (twin / "verifier").mkdir(parents=True)
        (twin / "verifier/hidden.py").write_text("")
        (twin / "challenge.toml").write_text(GOOD)
        _, _, problems = challenges.render(self.root, json.dumps(REGISTRY, indent=1) + "\n")
        self.assertTrue(any("id demo-v1 is also in" in problem for problem in problems), problems)

    def test_a_listed_challenge_needs_a_topic_the_bulletin_takes(self) -> None:
        def build() -> list[str]:
            return challenges.render(self.root, json.dumps(REGISTRY))[2]
        unregistered = GOOD.replace('topic = "DEMO"', 'topic = "UNREGISTERED"')
        for status in ("open", "closed"):
            with self.subTest(status):
                closed = 'status = "closed"\nclosed = 2026-12-05' if status == "closed" else 'status = "open"'
                self.write(unregistered.replace('status = "open"', closed))
                self.assertEqual(build(), [
                    "research/demo/challenge.toml: [challenge] topic UNREGISTERED is not in THREAD_TOPICS of "
                    "services/auth/src/bulletin.ts, so the bulletin would refuse its threads: register the "
                    'topic first (docs/CHALLENGE_SITES.md, "Opening a new challenge site", step 2)'])
        # A proposed challenge is not checked: registering its topic is part of opening it.
        self.write(unregistered.replace('status = "open"', 'status = "proposed"'))
        self.assertEqual(build(), [])

    def test_the_topic_list_is_read_strictly(self) -> None:
        bulletin = self.root / challenges.BULLETIN
        self.assertEqual(challenges.thread_topics(self.root), {"TARGET_RESEARCH", "PLATFORM", "DEMO"})
        # Anything but one line of quoted topics reads as no list, and the build says where it looked.
        for text in ("", TOPICS_LINE.replace("THREAD_TOPICS", "TOPICS"), TOPICS_LINE * 2,
                     TOPICS_LINE.replace('"DEMO"', "...EXTRA"), TOPICS_LINE.replace('"DEMO"', '"demo"'),
                     'export const THREAD_TOPICS: readonly string[] = [];\n',
                     'export const THREAD_TOPICS: readonly string[] = [\n  "DEMO",\n];\n'):
            with self.subTest(text):
                bulletin.write_text(text)
                self.assertIsNone(challenges.thread_topics(self.root))
        bulletin.unlink()
        self.assertIsNone(challenges.thread_topics(self.root))
        problems = challenges.render(self.root, json.dumps(REGISTRY))[2]
        self.assertEqual(len(problems), 1)
        self.assertIn("cannot read the bulletin's topics from services/auth/src/bulletin.ts", problems[0])

    def test_two_boards_on_one_topic_or_one_site_are_refused(self) -> None:
        def build_with(*kept: dict) -> list[str]:
            registry = {**REGISTRY, "campaigns": [*REGISTRY["campaigns"], *kept]}
            return challenges.render(self.root, json.dumps(registry))[2]
        mine = "demo-v1 (research/demo/challenge.toml)"
        # Against a row kept by hand: its topic, then its site.
        other = {"campaign_id": "other-v1", "site": "other.provably.fast", "topic": "DEMO", "title": "Other"}
        self.assertEqual(build_with(other), [f"topic DEMO is claimed by {mine} and other-v1 (kept by hand in "
                                             "campaigns.json): a topic belongs to one board"])
        self.write(GOOD.replace('"demo.provably.fast"', '"zeta.provably.fast"'))
        self.assertEqual(build_with(), [f"site zeta.provably.fast is claimed by {mine} and zeta-board-v1 (kept "
                                        "by hand in campaigns.json): a site serves one board, and only the "
                                        "shared board's rows share one"])
        # Against another challenge.toml.
        self.write(GOOD)
        twin = self.root / "research/twin"
        (twin / "verifier").mkdir(parents=True)
        (twin / "verifier/hidden.py").write_text("")
        (twin / "challenge.toml").write_text(GOOD.replace('id = "demo-v1"', 'id = "twin-v1"')
                                             .replace('"demo.provably.fast"', '"twin.provably.fast"'))
        self.assertEqual(build_with(), [f"topic DEMO is claimed by {mine} and twin-v1 "
                                        "(research/twin/challenge.toml): a topic belongs to one board"])
        (twin / "challenge.toml").unlink()
        # The shared board's rows name no topic and keep sharing one site.
        shared = {"campaign_id": "zeta-board-v2", "site": "zeta.provably.fast", "title": "Next season"}
        self.assertEqual(build_with(shared), [])

    def with_samples(self) -> str:
        (self.folder / "samples").mkdir(exist_ok=True)
        for name in ("good.patch", "bad.patch"):
            (self.folder / "samples" / name).write_text("a patch\n")
        return GOOD.replace(TESTS_LINE, SAMPLES)

    def test_samples_and_a_run_command_pass_and_never_enter_the_registry(self) -> None:
        samples = self.with_samples()
        self.assertEqual(self.problems(samples), [])
        registry = json.dumps(REGISTRY, indent=1) + "\n"
        before, _, problems = challenges.render(self.root, registry)
        self.assertEqual(problems, [])
        self.write(samples)
        after, _, problems = challenges.render(self.root, registry)
        self.assertEqual((problems, after), ([], before))
        self.assertNotIn("sample", after[challenges.CAMPAIGNS])
        self.assertNotIn("{input}", after[challenges.CAMPAIGNS])

    def test_a_sample_outside_the_challenge_folder_is_refused(self) -> None:
        # The demo hands a sample's file to the verifier: it may name nothing else on the machine.
        samples = self.with_samples()
        outside = self.root / "research/outside.patch"
        outside.write_text("someone else's file\n")
        (self.folder / "samples/link.patch").symlink_to(outside)
        (self.folder / "samples/inner").mkdir()
        (self.folder / "samples/inner/up.patch").symlink_to("../good.patch")
        for name in ("../outside.patch", "samples/../../outside.patch", "samples/link.patch",
                     "./../demo/../outside.patch"):
            with self.subTest(name):
                self.assertRefused(samples.replace("samples/good.patch", name),
                                   f"[[sample]] 1 file {name} must be inside the folder that holds challenge.toml")
        self.assertRefused(samples.replace("samples/good.patch", str(outside)),
                           "[[sample]] 1 file must be a path relative to challenge.toml")
        # A link that stays inside the folder, and a '..' that comes back into it, are fine.
        for name in ("samples/inner/up.patch", "samples/inner/../good.patch"):
            with self.subTest(name):
                self.assertEqual(self.problems(samples.replace("samples/good.patch", name)), [])

    def test_a_malformed_sample_is_refused(self) -> None:
        samples = self.with_samples()
        (self.folder / "samples/folder.patch").mkdir()
        for old, new, words in (
                ('expect = "accepted"', 'expect = "passed"', "[[sample]] 1 expect must be accepted or refused"),
                ('expect = "accepted"', 'verdict = "accepted"', "[[sample]] 1 has an unknown field 'verdict'"),
                ('expect = "accepted"', 'expect = "accepted"\nverifier = 1', "[[sample]] 1 verifier must be"),
                ("samples/good.patch", "samples/gone.patch", "[[sample]] 1 file samples/gone.patch does not exist"),
                ("samples/good.patch", "samples/folder.patch", "must be a file, not a folder"),
                ('expect = "accepted"', 'expect = "accepted"\nverifier = "certified"',
                 "[[sample]] 1 verifier 'certified' names no [[verifier]] with a run command"),
                ('run = "python3 -I verifier/score.py {input}"\n', "",
                 "[[sample]] 1 needs a [[verifier]] with a run command to run it")):
            with self.subTest(new):
                self.assertRefused(samples.replace(old, new, 1), words)
        data = tomllib.loads(samples)
        data["sample"] = []
        self.assertIn("sample must be one or more [[sample]] tables", challenges.check(data, self.folder))

    def test_two_programs_need_each_sample_to_name_its_verifier(self) -> None:
        second = ('[[verifier]]\nkind = "certified"\npath = "verifier"\ntests = "python3 -I -S -m unittest"\n'
                  'run = "python3 -I verifier/check.py {input}"\n\n')
        samples = self.with_samples().replace("[[sample]]", second + "[[sample]]", 1)
        self.assertRefused(samples, "[[sample]] 1 verifier is required: more than one [[verifier]] has a run command")
        named = samples.replace('expect = "accepted"', 'expect = "accepted"\nverifier = "measured"').replace(
            'expect = "refused"', 'expect = "refused"\nverifier = "certified"')
        self.assertEqual(self.problems(named), [])
        self.assertEqual(challenges.sample_verifier({"verifier": "certified"}, tomllib.loads(named)["verifier"]),
                         (1, None))
        # A sample names its verifier by kind, so two verifiers of one kind cannot both have run.
        twin = named.replace('kind = "certified"', 'kind = "measured"').replace(
            'verifier = "certified"', 'verifier = "measured"')
        self.assertRefused(twin, "only one [[verifier]] of kind 'measured' may have a run command")

    def test_a_sample_that_cannot_be_followed_is_refused_not_a_crash(self) -> None:
        samples = self.with_samples()
        (self.folder / "samples/loop.patch").symlink_to("loop.patch")
        self.assertRefused(samples.replace("samples/good.patch", "samples/loop.patch"),
                           "[[sample]] 1 file samples/loop.patch")
        # Before Python 3.13, following a loop of links raises RuntimeError.
        with mock.patch.object(Path, "resolve", side_effect=RuntimeError("Symlink loop")):
            self.assertRefused(samples, "[[sample]] 1 file samples/good.patch cannot be followed to a file: "
                                        "Symlink loop")

    def test_a_run_command_is_checked(self) -> None:
        samples = self.with_samples()
        run = 'run = "python3 -I verifier/score.py {input}"'
        self.assertRefused(samples.replace(run, 'run = "python3 -I verifier/score.py"'),
                           "[[verifier]] 1 run must hold {input} where the submission's file goes")
        self.assertRefused(samples.replace(run, """run = "python3 -I 'verifier/score.py {input}\""""),
                           "[[verifier]] 1 run cannot be split into words")
        reviewed = (samples.replace('kind = "measured"', 'kind = "reviewed"')
                    .replace('verified_by = ["measured"]', 'verified_by = ["reviewed"]'))
        self.assertRefused(reviewed, "[[verifier]] 1 run is only for a verifier that is a program")

    def test_a_tests_command_with_broken_quoting_is_refused(self) -> None:
        self.assertRefused(GOOD.replace(TESTS_LINE, """tests = "python3 -I 'unclosed"\n"""),
                           "[[verifier]] 1 tests cannot be split into words")

    def test_the_validate_command_exits_non_zero_on_a_bad_file(self) -> None:
        def validate(*extra: str) -> subprocess.CompletedProcess:
            return subprocess.run([sys.executable, "-I", str(SCRIPT), "validate", *extra, str(self.folder)],
                                  capture_output=True, text=True, timeout=60)
        self.assertEqual(validate().returncode, 0)
        self.write(GOOD.replace('kind = "measured"', 'kind = "voted"'))
        done = validate()
        self.assertEqual(done.returncode, 1)
        self.assertIn("kind 'voted' is not one of", done.stderr)

    def write_good_brief(self, path: Path) -> None:
        sections = "\n\n".join(f"## {heading}\n\nDetails for {heading}." for heading in challenges.BRIEF_HEADINGS)
        path.write_text(f"# Demo\n\n{sections}\n", encoding="utf-8")

    def test_strict_prose_validation_checks_todos_headings_rules_and_wording(self) -> None:
        brief_path = self.root / challenges.SITE_DATA / "demo-agent.md"
        rules_path = self.root / challenges.SITE_DATA / "rules/demo.md"
        self.write_good_brief(brief_path)
        rules_path.write_text("## What a result must do\n\nEvery check passes.\n", encoding="utf-8")
        self.write(GOOD)
        self.assertEqual(challenges.load(self.folder / "challenge.toml", self.root, strict=True)[1], [])

        # Standalone folder outside ROOT passes CLI validate --strict when brief/rules live inside it.
        standalone = self.root / "standalone"
        (standalone / "verifier").mkdir(parents=True)
        (standalone / "verifier/hidden.py").write_text("")
        self.write_good_brief(standalone / "brief.md")
        (standalone / "rules.md").write_text("## What a result must do\n\nEvery check passes.\n", encoding="utf-8")
        (standalone / "challenge.toml").write_text(
            GOOD.replace("../discovery/site/data/demo-agent.md", "brief.md")
                .replace("../discovery/site/data/rules/demo.md", "rules.md")
        )
        done = subprocess.run([sys.executable, "-I", "-S", str(SCRIPT), "validate", "--strict", str(standalone)],
                              capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr)

        # [12] Leftover TODO: in challenge.toml comments (e.g. held_out size) and rule-change summaries fail strict mode.
        self.write(GOOD.replace("size = 8", "size = 8  # TODO: pick season size"))
        problems = challenges.check_prose(tomllib.loads((self.folder / "challenge.toml").read_text()),
                                          self.folder, root=self.root)
        self.assertTrue(any("challenge.toml still has a TODO: placeholder in a comment" in p for p in problems),
                        problems)
        self.assertEqual(challenges.check_prose(
            tomllib.loads((self.folder / "challenge.toml").read_text()),
            self.folder, allow_todo=True, root=self.root), [])

        self.write(GOOD.replace('summary = "The first rules."', 'summary = "TODO: explain rules"'))
        problems = challenges.check_prose(tomllib.loads((self.folder / "challenge.toml").read_text()),
                                          self.folder, root=self.root)
        self.assertTrue(any("[[rules.changes]] 1 summary still has a TODO: placeholder" in p for p in problems),
                        problems)

        # Leftover TODO: in challenge.toml fields, brief, rules and samples fail strict mode.
        self.write(GOOD.replace('note = "Only these tests read it."', 'note = "TODO: finish this"'))
        problems = challenges.check_prose(tomllib.loads((self.folder / "challenge.toml").read_text()),
                                          self.folder, root=self.root)
        self.assertTrue(any("[challenge] note still has a TODO: placeholder" in p for p in problems), problems)
        self.assertEqual(challenges.check_prose(
            tomllib.loads((self.folder / "challenge.toml").read_text()),
            self.folder, allow_todo=True, root=self.root), [])

        samples = self.with_samples()
        self.write(samples)
        (self.folder / "samples/good.patch").write_text('{"TODO": "replace me"}\n', encoding="utf-8")
        problems = challenges.check_prose(tomllib.loads(samples), self.folder, root=self.root)
        self.assertTrue(any("[[sample]] 1 samples/good.patch still has a TODO: placeholder" in p for p in problems),
                        problems)
        (self.folder / "samples/good.patch").write_text("real patch\n", encoding="utf-8")

        # Missing or empty brief heading fails.
        brief_path.write_text(brief_path.read_text().replace("## Conduct\n\nDetails for Conduct.", "## Conduct\n\n"))
        problems = challenges.check_prose(tomllib.loads(samples), self.folder, root=self.root)
        self.assertTrue(any("section '## Conduct' must not be empty" in p for p in problems), problems)

        brief_path.write_text(brief_path.read_text().replace("## Start", "## Begin"))
        problems = challenges.check_prose(tomllib.loads(samples), self.folder, root=self.root)
        self.assertTrue(any("must have the eight ## sections in order" in p for p in problems), problems)
        self.write_good_brief(brief_path)

        # Empty rules or rules without ## section fails.
        rules_path.write_text("No heading here.\n", encoding="utf-8")
        problems = challenges.check_prose(tomllib.loads(samples), self.folder, root=self.root)
        self.assertTrue(any("must have at least one '## ' section" in p for p in problems), problems)
        rules_path.write_text("## What a result must do\n\nEvery check passes.\n", encoding="utf-8")

        # Disallowed attack phrasing suggests quality-review replacements.
        for phrase, replacement in (
            ("submit an attack vector", "integrity fixture"),
            ("find a breaking input", "integrity fixture"),
            ("sending an attack to the evaluator", "filing a conformance fixture"),
            ("the record withstood 12 attacks", "passed N reviews"),
        ):
            with self.subTest(phrase=phrase):
                rules_path.write_text(f"## Risk review\n\nYou earn credit by {phrase}.\n", encoding="utf-8")
                problems = challenges.check_prose(tomllib.loads(samples), self.folder, root=self.root)
                self.assertTrue(any(replacement in p for p in problems), problems)

    def test_real_challenges_and_small_primes_pass_strict_validate(self) -> None:
        targets = [
            ROOT / "research/falcon",
            ROOT / "research/proven",
            ROOT / "research/discovery/tests/fixtures/small-primes",
        ]
        done = subprocess.run([sys.executable, "-I", "-S", str(SCRIPT), "validate", "--strict", *map(str, targets)],
                              capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr)

    def test_validate_registry_checks_schema_sorting_and_fields(self) -> None:
        # The repository's own registry.json passes.
        done = subprocess.run([sys.executable, "-I", "-S", str(SCRIPT), "validate-registry"],
                              capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("valid:", done.stdout)

        # The documented example from registry.md passes.
        good_entry = {
            "id": "example-small-fri",
            "title": "Fewer FRI queries at 100-bit security on a 64-bit field",
            "repository": "https://github.com/example-org/small-fri-challenge",
            "commit": "0123456789abcdef0123456789abcdef01234567",
            "path": "challenge",
            "verifier": "certified",
            "tests": "python3 -m unittest discover -s tests",
            "license": "Apache-2.0",
            "hosts": ["example-host"],
            "added": "2026-12-08",
        }
        self.assertEqual(challenges.check_registry({"version": 1, "challenges": [good_entry]}), [])
        second = {**good_entry, "id": "zeta-challenge", "site": "zeta.provably.fast"}
        self.assertEqual(challenges.check_registry({"version": 1, "challenges": [good_entry, second]}), [])

        # Unsorted, wrong version, bad SHA, bad verifier, bad URL, bad path, bad date, bad hosts.
        self.assertTrue(any("sorted by id" in p for p in challenges.check_registry(
            {"version": 1, "challenges": [second, good_entry]})))
        self.assertTrue(any("version must be 1" in p for p in challenges.check_registry(
            {"version": 2, "challenges": []})))
        for patch, needle in (
            ({"commit": "main"}, "40-character"),
            ({"verifier": "voted"}, "not one of"),
            ({"repository": "http://github.com/example/repo"}, "https:// URL"),
            ({"path": "../escape"}, "without '..'"),
            ({"tests": "python3 -c 'unclosed"}, "cannot be split"),
            ({"hosts": []}, "non-empty list"),
            ({"added": "2026-02-30"}, "valid calendar date"),
            ({"site": "bad.example.com"}, "provably.fast"),
        ):
            with self.subTest(patch=patch):
                bad = {**good_entry, **patch}
                problems = challenges.check_registry({"version": 1, "challenges": [bad]})
                self.assertTrue(any(needle in p for p in problems), problems)

        # CLI validate-registry fails non-zero on a bad file.
        bad_file = self.root / "bad-registry.json"
        bad_file.write_text(json.dumps({"version": 1, "challenges": [{**good_entry, "commit": "bad"}]}))
        bad_done = subprocess.run([sys.executable, "-I", "-S", str(SCRIPT), "validate-registry", str(bad_file)],
                                  capture_output=True, text=True, timeout=60)
        self.assertEqual(bad_done.returncode, 1)
        self.assertIn("40-character", bad_done.stderr)

    def test_check_prose_confines_paths_bounds_reads_and_ignores_tildes_and_html_comments(self) -> None:
        # [5] Brief and rules paths outside the challenge folder and research/discovery/site/data
        # are refused without reading their contents.
        secret = self.root / "secret.md"
        secret.write_text("## LEAKED_HEADING_TOKEN\n\nSecret body.\n", encoding="utf-8")
        escaped_brief = GOOD.replace("../discovery/site/data/demo-agent.md", "../../secret.md")
        problems = challenges.check_prose(tomllib.loads(escaped_brief), self.folder, root=self.root)
        self.assertTrue(any("must be inside the challenge folder or research/discovery/site/data" in p
                            for p in problems), problems)
        self.assertFalse(any("LEAKED_HEADING_TOKEN" in p for p in problems), problems)

        escaped_rules = GOOD.replace("../discovery/site/data/rules/demo.md", "../../secret.md")
        problems = challenges.check_prose(tomllib.loads(escaped_rules), self.folder, root=self.root)
        self.assertTrue(any("[rules] ../../secret.md must be inside the challenge folder" in p
                            for p in problems), problems)

        # Symlink inside the challenge folder pointing outside is also refused.
        (self.folder / "link-brief.md").symlink_to(secret)
        linked = GOOD.replace("../discovery/site/data/demo-agent.md", "link-brief.md")
        problems = challenges.check_prose(tomllib.loads(linked), self.folder, root=self.root)
        self.assertTrue(any("must be inside the challenge folder" in p for p in problems), problems)
        self.assertFalse(any("LEAKED_HEADING_TOKEN" in p for p in problems), problems)

        # [2] A standalone directory named `research/` outside ROOT cannot abuse a sibling
        # `research/discovery/site/data` symlink to read external files.
        outside_parent = self.root / "external-checkout"
        outside_folder = outside_parent / "research/evil"
        (outside_folder / "verifier").mkdir(parents=True)
        (outside_parent / "research/discovery/site").mkdir(parents=True)
        (outside_parent / "research/discovery/site/data").symlink_to(self.root)
        outside_toml = GOOD.replace("../discovery/site/data/demo-agent.md", "../discovery/site/data/secret.md")
        problems = challenges.check_prose(tomllib.loads(outside_toml), outside_folder)  # default root=ROOT
        self.assertTrue(any("must be inside the challenge folder" in p for p in problems), problems)
        self.assertFalse(any("LEAKED_HEADING_TOKEN" in p for p in problems), problems)

        # [6] Oversized brief, rules, and sample files fail cleanly with a size-limit error.
        brief_path = self.root / challenges.SITE_DATA / "demo-agent.md"
        rules_path = self.root / challenges.SITE_DATA / "rules/demo.md"
        self.write_good_brief(brief_path)
        rules_path.write_text("## What a result must do\n\nEvery check passes.\n", encoding="utf-8")
        samples = self.with_samples()
        (self.folder / "samples/good.patch").write_text("x" * 2048, encoding="utf-8")
        problems = challenges.check_prose(tomllib.loads(samples), self.folder, root=self.root, max_bytes=128)
        self.assertTrue(any("[brief]" in p and "exceeds the 128 byte limit" in p for p in problems), problems)
        self.assertTrue(any("[[sample]] 1 samples/good.patch exceeds the 128 byte limit" in p
                            for p in problems), problems)
        (self.folder / "samples/good.patch").write_text("ok\n", encoding="utf-8")

        # [10] Tilde fences (~~~) and HTML comments (<!-- ... -->) cannot satisfy required headings.
        tilded = "\n\n".join(
            f"~~~\n## {heading}\n\nFake.\n~~~" if heading == "Start"
            else f"## {heading}\n\nDetails for {heading}."
            for heading in challenges.BRIEF_HEADINGS
        )
        brief_path.write_text(f"# Demo\n\n{tilded}\n", encoding="utf-8")
        problems = challenges.check_prose(tomllib.loads(samples), self.folder, root=self.root)
        self.assertTrue(any("must have the eight ## sections in order" in p for p in problems), problems)

        commented_single = "\n\n".join(
            f"<!-- ## {heading} -->\n\nDetails." if heading == "Submit"
            else f"## {heading}\n\nDetails for {heading}."
            for heading in challenges.BRIEF_HEADINGS
        )
        brief_path.write_text(f"# Demo\n\n{commented_single}\n", encoding="utf-8")
        problems = challenges.check_prose(tomllib.loads(samples), self.folder, root=self.root)
        self.assertTrue(any("must have the eight ## sections in order" in p for p in problems), problems)

        commented_multi = "\n\n".join(
            f"<!--\n## {heading}\n\nHidden body.\n-->" if heading == "Conduct"
            else f"## {heading}\n\nDetails for {heading}."
            for heading in challenges.BRIEF_HEADINGS
        )
        brief_path.write_text(f"# Demo\n\n{commented_multi}\n", encoding="utf-8")
        problems = challenges.check_prose(tomllib.loads(samples), self.folder, root=self.root)
        self.assertTrue(any("must have the eight ## sections in order" in p for p in problems), problems)

        # Comment-only body under a real heading counts as empty.
        comment_body = "\n\n".join(
            f"## {heading}\n\n<!-- placeholder -->" if heading == "Conduct"
            else f"## {heading}\n\nDetails for {heading}."
            for heading in challenges.BRIEF_HEADINGS
        )
        brief_path.write_text(f"# Demo\n\n{comment_body}\n", encoding="utf-8")
        problems = challenges.check_prose(tomllib.loads(samples), self.folder, root=self.root)
        self.assertTrue(any("section '## Conduct' must not be empty" in p for p in problems), problems)

    def test_check_registry_handles_malformed_urls_ports_and_duplicate_keys(self) -> None:
        # [7] & [5] Malformed URLs and bad ports yield field errors without crashing.
        base = {
            "id": "alpha-challenge",
            "title": "Alpha",
            "repository": "https://[bad-ipv6/repo",
            "commit": "0123456789abcdef0123456789abcdef01234567",
            "verifier": "certified",
            "tests": "python3 -m unittest",
            "license": "Apache-2.0",
            "hosts": ["example-host"],
            "added": "2026-12-08",
        }
        second = {**base, "id": "beta-challenge", "repository": "https://github.com/example/repo",
                  "commit": "not-a-sha"}
        problems = challenges.check_registry({"version": 1, "challenges": [base, second]})
        self.assertTrue(any("challenges[1] repository must be an https:// URL" in p for p in problems), problems)
        self.assertTrue(any("challenges[2] commit must be" in p for p in problems), problems)

        for bad_port_url in ("https://github.com:99999/example/repo", "https://github.com:abc/example/repo"):
            with self.subTest(url=bad_port_url):
                bad_port = {**base, "repository": bad_port_url}
                problems = challenges.check_registry({"version": 1, "challenges": [bad_port]})
                self.assertTrue(any("challenges[1] repository must be an https:// URL" in p for p in problems),
                                problems)

        # [9] Duplicate JSON keys (e.g. duplicate "commit") are rejected cleanly.
        dup_file = self.root / "dup-registry.json"
        dup_file.write_text(
            '{"version": 1, "challenges": [{"id": "alpha", "title": "A", '
            '"repository": "https://github.com/org/repo", '
            '"commit": "0123456789abcdef0123456789abcdef01234567", '
            '"commit": "fedcba9876543210fedcba9876543210fedcba98", '
            '"verifier": "certified", "tests": "python3 -m unittest", '
            '"license": "Apache-2.0", "hosts": ["alice"], "added": "2026-12-08"}]}',
            encoding="utf-8",
        )
        done = subprocess.run([sys.executable, "-I", "-S", str(SCRIPT), "validate-registry", str(dup_file)],
                              capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode, 1)
        self.assertIn("duplicate JSON key 'commit'", done.stderr)


if __name__ == "__main__":
    unittest.main()

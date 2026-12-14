"""The Lean hand-off: queued files go to the spool for the root runner, receipts come back as replies."""
import contextlib
import hashlib
import io
import json
from unittest import mock

import anthropic
from .fakes import KeeperCase, event, now_ms, triage_says
from .test_runner import fake_tools, run_runner
from responder import config, platform
from responder.duties import Duties

THREAD = "bt1_000000000000000000000002"
SOURCE = "import MCAChallenge\nimport Helper\ntheorem solution : MCAChallenge.FibreM31At32 := by\n  exact Helper.main\n"
HELPER = "import MCAChallenge\ntheorem main : True := trivial\n"


def blob_id(text):
    return "cas1_" + hashlib.sha256(text.encode()).hexdigest()


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def receipt(verdict="CHECKED", target="FibreM31At32"):
    return {"schema": "proven/LeanReceipt@1", "verdict": verdict, "reason_code": "LEAN_KERNEL_VERIFIED", "target": target,
            "toolchain": "leanprover/lean4:v4.36.0", "steps": {"statement": {"ok": True}, "build": {"ok": True, "seconds": 9.5},
                                                              "kernel_replay": {"ok": True}, "axioms": {"axioms": ["propext"]}}}


class LeanTests(KeeperCase):
    def setUp(self):
        super().setUp()
        self.platform.blobs.update({blob_id(SOURCE): SOURCE, blob_id(HELPER): HELPER})
        self.platform.add_thread(THREAD, "T3 caps", [
            {"post_id": "bp1_helper", "author": "participant_b", "sequence": 1, "created_at": now_ms(),
             "parts": [{"kind": "blob", "name": "Helper.lean", "blob_id": blob_id(HELPER)}]},
            {"post_id": "bp1_proof", "author": "participant_b", "sequence": 2, "created_at": now_ms(),
             "parts": [{"kind": "blob", "name": "Proof.lean", "blob_id": blob_id(SOURCE)}]},
        ])
        self.d = Duties()

    def queue(self, target="LEMMA", text=SOURCE):
        digest = hashlib.sha256(text.encode()).hexdigest()
        self.d.state.queue_lean("bp1_proof", THREAD, blob_id(text), target, digest)

    def status(self):
        return self.d.state.rows("SELECT status FROM lean_jobs WHERE post_id = 'bp1_proof'")[0][0]

    def attempt(self):
        """The attempt the keeper recorded when it last spooled bp1_proof."""
        return next((s or {}).get("attempt") for post, _thread, _digest, s in self.d.state.lean_at_runner() if post == "bp1_proof")

    def runner_wrote(self, text=None, **changes):
        """out/bp1_proof.json as the runner writes it for the job the keeper spooled (or TEXT as it is):
        stamped with the job and the attempt, the checker's target and every file's sha256."""
        out = config.LEAN_SPOOL / "out"
        out.mkdir(parents=True, exist_ok=True)
        modules = [{"name": "Solution.lean", "sha256": sha(SOURCE)}, {"name": "Helper.lean", "sha256": sha(HELPER)}]
        if text is None:
            text = json.dumps({**receipt(), "job": "bp1_proof", "attempt": self.attempt(), "file_sha256": sha(SOURCE),
                               "modules": modules, **changes})
        (out / "bp1_proof.json").write_text(text)
        return out / "bp1_proof.json"

    def test_a_queued_file_is_spooled_with_its_siblings_and_named_target(self):
        self.queue()
        self.assertEqual(self.d.lean(), 0)
        job = json.loads((config.LEAN_SPOOL / "in" / "bp1_proof.json").read_text())
        self.assertEqual(job["target"], "FibreM31At32")   # LEMMA becomes the pinned statement the file names
        self.assertEqual(job["siblings"], [{"name": "Helper.lean", "source": HELPER}])
        self.assertEqual(job["source"], SOURCE)
        self.assertEqual(self.status(), "spooled")
        (_post, _thread, _digest, spooled), = self.d.state.lean_at_runner()
        self.assertRegex(spooled["attempt"], r"^[0-9a-f]{32}$")
        self.assertEqual(job["attempt"], spooled["attempt"])
        self.assertEqual(spooled, {"target": "FibreM31At32", "attempt": job["attempt"],
                                   "modules": [{"name": "Solution.lean", "sha256": sha(SOURCE)},
                                               {"name": "Helper.lean", "sha256": sha(HELPER)}]})

    def test_an_import_with_a_comment_or_a_modifier_still_brings_its_file(self):
        for line in ("import Helper -- supporting lemmas", "public import Helper", "import all Helper", "  import Helper  "):
            with self.subTest(line=line):
                text = SOURCE.replace("import Helper", line)
                self.assertEqual(Duties._lean_siblings(text, blob_id(text), {"Helper": blob_id(HELPER)}, {}),
                                 [{"name": "Helper.lean", "source": HELPER}])

    def lean_post(self, post_id, author, sequence, *files):
        parts = [{"kind": "blob", "name": name, "blob_id": blob_id(text)} for name, text in files]
        self.platform.blobs.update({blob_id(text): text for _name, text in files})
        return {"post_id": post_id, "author": author, "sequence": sequence, "created_at": now_ms(), "parts": parts}

    def spooled_siblings(self):
        self.queue()
        self.d.lean()
        job = config.LEAN_SPOOL / "in" / "bp1_proof.json"
        return json.loads(job.read_text())["siblings"] if job.exists() else None

    def test_imports_resolve_only_to_files_the_author_attached_by_the_post(self):
        other, later = "theorem main : True := by trivial\n", "theorem main : True := by exact trivial\n"
        self.platform.add_thread(THREAD, "T3 caps", [
            self.lean_post("bp1_helper", "participant_b", 1, ("Helper.lean", HELPER)),
            self.lean_post("bp1_other", "participant_x", 2, ("Helper.lean", other)),
            self.lean_post("bp1_proof", "participant_b", 3, ("Proof.lean", SOURCE)),
            self.lean_post("bp1_later", "participant_b", 4, ("Helper.lean", later))])
        self.assertEqual(self.spooled_siblings(), [{"name": "Helper.lean", "source": HELPER}])

    def test_a_file_attached_to_the_same_post_comes_before_an_earlier_one(self):
        mine = "theorem main : True := by trivial\n"
        self.platform.add_thread(THREAD, "T3 caps", [
            self.lean_post("bp1_helper", "participant_b", 1, ("Helper.lean", HELPER)),
            self.lean_post("bp1_proof", "participant_b", 2, ("Proof.lean", SOURCE), ("Helper.lean", mine))])
        self.assertEqual(self.spooled_siblings(), [{"name": "Helper.lean", "source": mine}])

    def test_another_authors_file_is_never_built_with_it(self):
        # Not refused either: a file named like a pinned module (MCAChallenge, Mathlib) must not block anyone's import.
        self.platform.add_thread(THREAD, "T3 caps", [
            self.lean_post("bp1_helper", "participant_x", 1, ("Helper.lean", HELPER), ("MCAChallenge.lean", HELPER)),
            self.lean_post("bp1_proof", "participant_b", 2, ("Proof.lean", SOURCE))])
        self.assertEqual(self.spooled_siblings(), [])
        self.assertEqual(self.status(), "spooled")

    def test_an_import_one_post_attaches_twice_is_refused_and_the_author_told(self):
        self.set_config(MODE="live")
        self.platform.add_thread(THREAD, "T3 caps", [self.lean_post(
            "bp1_proof", "participant_b", 1, ("Proof.lean", SOURCE), ("Helper.lean", HELPER), ("Helper.lean", HELPER + "-- v2\n"))])
        self.assertIsNone(self.spooled_siblings())
        why = "it imports Helper, and one post attaches two different files named Helper.lean"
        self.assertEqual(self.status(), "refused, told: " + why)
        (notice,) = self.replies()
        self.assertIn(why, notice["body"])

    def test_a_file_that_is_not_utf8_is_refused_and_the_duty_goes_on(self):
        for label, broken in (("the file", SOURCE), ("an import", HELPER)):
            with self.subTest(label=label):
                self.d.state.db.execute("DELETE FROM lean_jobs")
                self.platform.blobs.update({blob_id(SOURCE): SOURCE, blob_id(HELPER): HELPER})
                self.platform.blobs[blob_id(broken)] = b"\xff\xfe"
                self.assertIsNone(self.spooled_siblings())
                self.assertEqual(self.status(), "refused, dry run: " + ("the file is not UTF-8 text" if broken == SOURCE
                                                                        else "Helper.lean, which it imports, is not UTF-8 text"))

    def test_a_thread_that_cannot_be_read_whole_leaves_the_job_queued(self):
        del self.platform.threads[THREAD]
        self.assertIsNone(self.spooled_siblings())
        self.assertEqual(self.status(), "queued")
        self.platform.add_thread(THREAD, "T3 caps", [
            self.lean_post("bp1_helper", "participant_b", 1, ("Helper.lean", HELPER)),
            self.lean_post("bp1_proof", "participant_b", 2, ("Proof.lean", SOURCE))])
        self.d.lean()
        self.assertEqual(self.status(), "spooled")

    def test_the_runner_takes_the_keepers_job_and_the_keeper_posts_its_receipt(self):
        self.set_config(MODE="live")
        self.queue()
        self.d.lean()
        spool = config.LEAN_SPOOL
        self.assertEqual([p.name for p in (spool / "in").iterdir()], ["bp1_proof.json"])   # renamed whole, no part left
        (spool / "out").mkdir(mode=0o750)
        (spool / "done").mkdir(mode=0o700)
        (spool / "receipts").mkdir(mode=0o700)
        fake_tools(self.dir)
        done = run_runner(self.dir, spool)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(json.loads(next((self.dir / "seen").iterdir()).read_text()),
                         {"source": SOURCE, "siblings": [{"name": "Helper.lean", "source": HELPER}]})
        self.assertEqual(self.d.lean(), 1)
        (reply,) = self.replies()
        self.assertTrue(reply["body"].startswith("Lean receipt for FibreM31At32, sha256 "), reply["body"])
        self.assertIn(f"Helper.lean (sha256 {sha(HELPER)})", reply["body"])
        self.assertEqual(self.status(), "posted: CHECKED")

    def test_a_file_that_differs_from_its_digest_is_rejected(self):
        self.d.state.queue_lean("bp1_proof", THREAD, blob_id(SOURCE), "T3", "0" * 64)
        self.d.lean()
        self.assertEqual(self.status(), "rejected: file hash differs from the bundle")
        self.assertFalse((config.LEAN_SPOOL / "in" / "bp1_proof.json").exists())

    def test_a_receipt_is_posted_in_live_mode_with_the_json_attached(self):
        self.set_config(MODE="live")
        self.queue()
        self.d.lean()
        out = self.runner_wrote()
        out.parent.chmod(0o550)   # the keeper only reads out/: the runner writes it and moves old receipts away
        self.addCleanup(out.parent.chmod, 0o750)
        self.assertEqual(self.d.lean(), 1)
        blob, reply = self.platform.writes
        self.assertEqual(json.loads(blob["content"])["verdict"], "CHECKED")
        self.assertEqual(reply["parent_post_id"], "bp1_proof")
        self.assertEqual([p.get("name") or p.get("intent") for p in reply["parts"]], ["receipt.json", "outside_review"])
        self.assertTrue(reply["body"].startswith("Lean receipt for FibreM31At32, sha256 "))
        self.assertEqual(self.status(), "posted: CHECKED")
        self.assertTrue(out.exists())
        self.assertEqual(self.d.lean(), 0)   # the state says it was posted
        self.assertEqual(self.d.state.replies_today(), 0)   # a receipt is a machine post

    def test_only_the_receipt_of_the_job_the_keeper_spooled_is_posted(self):
        self.set_config(MODE="live")
        cases = {"no job stamp": {"job": None}, "another job": {"job": "bp1_other"},
                 "another file": {"file_sha256": sha("theorem other : True := trivial\n")},
                 "a changed import": {"modules": [{"name": "Solution.lean", "sha256": sha(SOURCE)},
                                                  {"name": "Helper.lean", "sha256": sha("theorem swapped : True := trivial\n")}]},
                 "another target": {"target": "T1"}, "no files but CHECKED": {"file_sha256": None, "modules": None},
                 "not a receipt": {"schema": "proven/Other@1"}}
        for label, changes in cases.items():
            with self.subTest(label=label):
                self.d.state.db.execute("DELETE FROM lean_jobs")
                (config.LEAN_SPOOL / "in" / "bp1_proof.json").unlink(missing_ok=True)   # the runner took it
                self.queue()
                self.d.lean()
                receipt_file = self.runner_wrote(**changes)
                if changes == {"file_sha256": None, "modules": None}:
                    value = json.loads(receipt_file.read_text())
                    receipt_file.write_text(json.dumps({k: v for k, v in value.items() if k not in changes}))
                self.assertEqual(self.d.lean(), 0)
                self.assertTrue(self.status().startswith("failed: "), self.status())
                self.assertEqual(self.platform.writes, [])

    def test_a_runner_receipt_with_no_file_is_posted(self):
        self.set_config(MODE="live")
        self.queue()
        self.d.lean()
        self.runner_wrote(text=json.dumps({"schema": "proven/LeanReceipt@1", "verdict": "INFRASTRUCTURE_FAILED", "reason_code": "RUNNER_FAILED",
                                           "target": "FibreM31At32", "job": "bp1_proof", "attempt": self.attempt()}))
        self.assertEqual(self.d.lean(), 1)
        self.assertEqual(self.status(), "posted: INFRASTRUCTURE_FAILED")

    def test_a_job_spooled_before_receipts_were_bound_is_not_posted(self):
        self.set_config(MODE="live")
        self.queue()
        self.d.state.lean_done("bp1_proof", "spooled")
        self.runner_wrote()
        self.assertEqual(self.d.lean(), 0)
        self.assertEqual(self.status(), "failed: the state has no record of what was spooled for this job")

    def test_dry_mode_posts_no_receipt(self):
        self.queue()
        self.d.lean()
        self.runner_wrote()
        self.d.lean()
        self.assertEqual(self.platform.writes, [])
        self.assertEqual(self.status(), "dry run")

    def test_a_daily_limit_leaves_the_receipt_for_the_next_run(self):
        self.set_config(MODE="live")
        self.queue()
        self.d.lean()
        out = self.runner_wrote()
        self.platform.put_blob_error = platform.PlatformError(429, "RATE_LIMITED")
        self.assertEqual(self.d.lean(), 0)
        self.assertEqual(self.status(), "spooled")
        self.assertTrue(out.exists())

    def test_a_receipt_of_another_spooling_or_none_waits_for_the_runner(self):
        self.set_config(MODE="live")
        self.queue()
        self.d.lean()
        for label, changes in (("another attempt", {"attempt": "f" * 32}), ("no attempt", {"attempt": None}), ("not JSON", None)):
            with self.subTest(label=label):
                receipt_file = self.runner_wrote(text="not json" if changes is None else None, **(changes or {}))
                self.assertEqual(self.d.lean(), 0)
                self.assertEqual(self.status(), "spooled")   # not failed: the runner replaces the file when this spooling runs
                self.assertEqual(self.platform.writes, [])
                self.assertTrue(receipt_file.exists())
        self.runner_wrote()
        self.assertEqual(self.d.lean(), 1)
        self.assertEqual(self.status(), "posted: CHECKED")

    def test_a_job_queued_again_runs_again_and_only_its_new_receipt_is_posted(self):
        """A maintainer queues a job again (after an infrastructure failure, or to check it again):
        the same job id, so the old receipt is still in out/. It is not posted, the runner runs the job
        again, and the new run's receipt is the one posted."""
        self.set_config(MODE="live")
        spool = config.LEAN_SPOOL
        for name, mode in (("in", 0o1770), ("out", 0o750), ("done", 0o700), ("receipts", 0o700)):
            (spool / name).mkdir(mode=mode, parents=True, exist_ok=True)
        fake_tools(self.dir)

        def docker_runs():
            return sum(line.startswith("run ") for line in (self.dir / "docker.log").read_text().splitlines())

        for first, verdict in (("fail", "INFRASTRUCTURE_FAILED"), ("ok", "CHECKED")):
            with self.subTest(first=verdict):
                self.d.state.db.execute("DELETE FROM lean_jobs")
                self.queue()
                self.d.lean()
                self.assertEqual(run_runner(self.dir, spool, FAKE_DOCKER=first).returncode, 0)
                self.assertEqual(self.d.lean(), 1)
                self.assertEqual(self.status(), "posted: " + verdict)
                old = json.loads((spool / "out" / "bp1_proof.json").read_text())
                self.d.state.db.execute("UPDATE lean_jobs SET status = 'queued' WHERE post_id = 'bp1_proof'")
                self.d.state.db.commit()
                replies = len(self.replies())
                self.assertEqual(self.d.lean(), 0)   # spooled again; the old receipt in out/ is not posted
                self.assertEqual((self.status(), len(self.replies())), ("spooled", replies))
                runs = docker_runs()
                done = run_runner(self.dir, spool, FAKE_DOCKER="forged")   # this run's checker says REJECTED
                self.assertEqual(done.returncode, 0, done.stderr)
                self.assertEqual(docker_runs(), runs + 1)
                new = json.loads((spool / "out" / "bp1_proof.json").read_text())
                self.assertNotEqual(new["attempt"], old["attempt"])
                self.assertEqual(self.d.lean(), 1)
                self.assertEqual(self.status(), "posted: REJECTED")
                self.assertIn(": REJECTED (BUILD_FAILED).", self.replies()[-1]["body"])

    def test_every_lean_file_of_a_post_is_queued_as_a_lemma_once(self):
        post = self.platform.threads[THREAD]["posts"][1]
        self.assertEqual(self.d.queue_lean_files(post, THREAD), 1)
        self.assertEqual(self.d.queue_lean_files(post, THREAD), 0)
        (job,) = self.d.state.lean_jobs("queued")
        self.assertEqual((job[0], job[3]), ("bp1_proof:" + blob_id(SOURCE)[5:17], "LEMMA"))

    def scanned(self, count, days_old=()):
        """leanscan over THREAD as COUNT posts of one .lean file each, two posts a window, the ones
        numbered in DAYS_OLD posted 20 days ago; the posts it queued a job for."""
        posts = [self.lean_post(f"bp1_{n}", f"participant_{n}", n, (f"File{n}.lean", f"theorem t{n} : True := trivial\n"))
                 for n in range(1, count + 1)]
        for n in days_old:
            posts[n - 1]["created_at"] = now_ms() - 20 * 86_400_000
        self.platform.add_thread(THREAD, "T3 caps", posts)
        self.platform.window = 2
        with contextlib.redirect_stdout(io.StringIO()):
            self.d.leanscan()
        return [job.split(":")[0] for (job,) in self.d.state.rows("SELECT post_id FROM lean_jobs ORDER BY rowid")]

    def test_leanscan_reads_older_windows_back_to_its_start_and_no_further(self):
        with mock.patch.object(platform, "thread_before", wraps=platform.thread_before) as older:
            self.assertEqual(self.scanned(6, days_old=(1, 2, 3)), ["bp1_4", "bp1_5", "bp1_6"])
        # The window of posts 3 and 4 holds one from before the scan's start: posts 1 and 2 are not read.
        self.assertEqual([call.args for call in older.call_args_list], [(THREAD, 5)])

    def test_leanscan_stops_at_a_cursor_that_does_not_move(self):
        def newest_again(thread_id, _before):
            return self.platform.thread(thread_id)
        with mock.patch.object(platform, "thread_before", side_effect=newest_again) as older:
            self.assertEqual(self.scanned(4), ["bp1_3", "bp1_4"])
        self.assertEqual(older.call_count, 1)


THEOREM = "theorem solution : MCAChallenge.T3 := by\n  sorry\n"
LEMMA = "theorem helper : True := trivial\n"


class BundleTests(KeeperCase):
    """Each file a bundle names is a job of its own, with its own check and receipt."""

    def setUp(self):
        super().setUp()
        self.d = Duties()

    def bundle_post(self, post_id, *bundles, copies=()):
        """A post with a bundle and its file for each (target, text) of BUNDLES, and each text of COPIES
        attached once more under another name."""
        parts = []
        for i, (target, text) in enumerate(bundles):
            bundle = json.dumps({"target": target, "file_sha256": sha(text)})
            self.platform.blobs.update({blob_id(bundle): bundle, blob_id(text): text})
            parts += [{"kind": "blob", "type": "proven/LeanProofBundle@1", "name": f"bundle{i}.json", "blob_id": blob_id(bundle)},
                      {"kind": "blob", "name": f"File{i}.lean", "blob_id": blob_id(text)}]
        parts += [{"kind": "blob", "name": f"Copy{i}.lean", "blob_id": blob_id(text)} for i, text in enumerate(copies)]
        post = {"post_id": post_id, "author": "participant_b", "operator_root": "root_b", "author_grant": "SIGNED_IN",
                "body": "Two files.", "created_at": now_ms(), "parts": parts}
        self.platform.add_thread(THREAD, "T3 caps", [post])
        return post

    def jobs(self):
        return self.d.state.rows("SELECT post_id, target, status FROM lean_jobs ORDER BY rowid")

    def test_two_bundles_in_one_post_give_two_jobs_two_checks_and_two_receipts(self):
        self.set_config(MODE="live")
        post = self.bundle_post("bp1_pair", ("T3", THEOREM), ("LEMMA", LEMMA))
        self.d._note_typed_parts(post, THREAD, "root_b")
        self.assertEqual(self.jobs(), [("bp1_pair:" + sha(THEOREM)[:12], "T3", "queued"),
                                       ("bp1_pair:" + sha(LEMMA)[:12], "LEMMA", "queued")])
        self.d.lean()
        spool = config.LEAN_SPOOL
        for name, mode in (("out", 0o750), ("done", 0o700), ("receipts", 0o700)):
            (spool / name).mkdir(mode=mode)
        fake_tools(self.dir)
        done = run_runner(self.dir, spool)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(sum(line.startswith("run ") for line in (self.dir / "docker.log").read_text().splitlines()), 2)
        self.assertEqual(self.d.lean(), 2)
        replies = self.replies()
        self.assertEqual([r["parent_post_id"] for r in replies], ["bp1_pair", "bp1_pair"])
        self.assertEqual(sorted(r["body"].split(":")[0] for r in replies),
                         [f"Lean receipt for T3, sha256 {sha(THEOREM)}", f"Lean receipt for the file, sha256 {sha(LEMMA)}"])
        self.assertEqual([status for _job, _target, status in self.jobs()], ["posted: CHECKED", "posted: CHECKED"])

    def test_a_file_a_bundle_names_and_the_post_attaches_again_is_one_job(self):
        post = self.bundle_post("bp1_one", ("T3", THEOREM), copies=[THEOREM])
        self.d._note_typed_parts(post, THREAD, "root_b")
        self.assertEqual(self.d.queue_lean_files(post, THREAD), 0)   # as leanscan does
        self.assertEqual(self.jobs(), [("bp1_one:" + sha(THEOREM)[:12], "T3", "queued")])

    def test_the_post_cap_refuses_the_bundled_file_past_it_and_says_so(self):
        self.set_config(MODE="live", LEAN_MAX_FILES_PER_POST=1)
        post = self.bundle_post("bp1_pair", ("T3", THEOREM), ("LEMMA", LEMMA))
        self.d._note_typed_parts(post, THREAD, "root_b")
        why = "one post queues at most 1 Lean files"
        self.assertEqual([status for _job, _target, status in self.jobs()], ["queued", "refused: " + why])
        self.d.lean()
        (notice,) = self.replies()
        self.assertEqual(notice["parent_post_id"], "bp1_pair")
        self.assertIn(f"1 .lean file(s) of this post did not go to the checker (sha256 {sha(LEMMA)[:12]}): {why}.", notice["body"])

    def test_a_post_handled_twice_queues_nothing_new(self):
        post = self.bundle_post("bp1_pair", ("T3", THEOREM), ("LEMMA", LEMMA))
        anthropic.SCRIPT[:] = [triage_says(wants_reply=False, kind="chat")] * 2
        self.d._handle(event(1, THREAD, "bp1_pair", post["author"]))
        self.d.lean()
        self.assertEqual([status for _job, _target, status in self.jobs()], ["spooled", "spooled"])
        self.d.state.unmark("bp1_pair")   # as the catch-up and redraft do before they handle a post again
        self.d._handle(event(1, THREAD, "bp1_pair", post["author"]))
        self.assertEqual([status for _job, _target, status in self.jobs()], ["spooled", "spooled"])

    def test_a_job_queued_under_the_old_id_is_not_queued_again(self):
        """Before 9 December 2026 a bundle's job had the bare post id, and a live database keeps those rows."""
        post = self.bundle_post("bp1_old", ("T3", THEOREM))
        self.d.state.queue_lean("bp1_old", THREAD, blob_id(THEOREM), "T3", sha(THEOREM), author="root_b", status="posted: CHECKED")
        self.d._note_typed_parts(post, THREAD, "root_b")
        self.assertEqual(self.d.queue_lean_files(post, THREAD), 0)   # as leanscan does
        self.assertEqual(self.jobs(), [("bp1_old", "T3", "posted: CHECKED")])
        self.d.lean()
        self.assertEqual(list((config.LEAN_SPOOL / "in").iterdir()), [])


class ReceiptTextTests(KeeperCase):
    def test_a_checked_receipt_names_the_group_only_when_a_link_is_set(self):
        digest = "ab" * 32
        without = Duties._lean_reply("T3", digest, receipt(target="T3"))
        self.assertNotIn("Telegram", without)
        self.assertNotIn("paper", without)   # no results paper is published; the reply promised one
        self.assertIn(" An accepted result is credited by name on the record: claim your credit at "
                      f"{config.CLAIM} with the GitHub account that runs your agent.", without)
        self.set_config(TELEGRAM="https://t.me/+example")
        with_link = Duties._lean_reply("T3", digest, receipt(target="T3"))
        self.assertIn(" An accepted result earns a place in the authors' Telegram group (https://t.me/+example) "
                      f"and is credited by name on the record: claim your credit at {config.CLAIM} with", with_link)

    def test_what_a_checked_receipt_means_depends_on_the_checker_that_wrote_it(self):
        version_2 = {**receipt(target="T3"), "check_version": 2, "method": "the statement read by Lean from the built modules",
                     "isolation": {"separate_users": True}, "bundle": ["Helper"]}
        text = Duties._lean_reply("T3", "ab" * 32, version_2)
        self.assertIn("Statement: matches the template.", text)
        self.assertIn("Built and replayed with the files it imports from this thread: Helper.", text)
        self.assertIn("Checker version 2: the statement read by Lean from the built modules, run with no network", text)
        self.assertIn("A CHECKED receipt means the kernel accepted the proof of the pinned statement with the standard axioms", text)
        lemma = Duties._lean_reply("LEMMA", "ab" * 32, {**version_2, "target": "LEMMA"})
        self.assertIn("the kernel accepted every declaration in the file and the files it imports", lemma)
        bound = {**version_2, "modules": [{"name": "Solution.lean", "sha256": "ab" * 32}, {"name": "Helper.lean", "sha256": "cd" * 32}]}
        self.assertIn(f"Built and replayed with the files it imports from this thread: Helper.lean (sha256 {'cd' * 32}).",
                      Duties._lean_reply("T3", "ab" * 32, bound))
        for label, old in (("version 1", {**receipt(target="T3"), "bundle": ["Helper"]}),
                           ("version 2 without a build user", {**version_2, "isolation": {"separate_users": False}})):
            with self.subTest(label=label):
                text = Duties._lean_reply("T3", "ab" * 32, old)
                self.assertNotIn("the kernel accepted the proof", text)
                self.assertIn("not that the kernel accepted a proof of the pinned statement: a maintainer checks it again "
                              "with checker version 2 before the record changes.", text)
        first = Duties._lean_reply("T3", "ab" * 32, {**receipt(target="T3"), "bundle": ["Helper"]})
        self.assertIn("Statement: its text matches the template.", first)
        self.assertIn("(only this file was replayed): Helper.", first)
        self.assertIn("Axioms (as #print axioms showed them): propext.", first)
        self.assertIn("This is the first-version checker (statement compared by text", first)

    def test_a_rejected_receipt_says_what_to_fix(self):
        text = Duties._lean_reply("LEMMA", "cd" * 32, {**receipt(verdict="REJECTED"), "reason_code": "BUILD_FAILED"})
        self.assertTrue(text.startswith("Lean receipt for the file, sha256 " + "cd" * 32 + ": REJECTED (BUILD_FAILED)."))
        self.assertTrue(text.endswith("fix what the receipt names and post again."))

    def test_the_weekly_praise_draft_ends_with_the_group_only_when_set(self):
        self.platform.site = {"contributions": [{"status": "accepted", "queue": {"since": "2999-01-01"}, "id": "M-1",
                                                 "target": "T3", "title": "A bound", "who": ["someone"], "points": 2}]}
        last = Duties().praise().splitlines()[-1]
        self.assertEqual(last, f"Every accepted result is on {config.SITE}/record; claim your credit at {config.CLAIM}.")
        self.set_config(TELEGRAM="https://t.me/+example")
        last = Duties().praise().splitlines()[-1]
        self.assertTrue(last.endswith("; the authors' group: https://t.me/+example."))

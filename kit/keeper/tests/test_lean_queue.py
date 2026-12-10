"""Fair use of the one serial Lean runner: caps per post and per operator, a size limit before the
spool, operators in turn at the runner, and a notice to the author for every file not checked."""
import hashlib

from .fakes import KeeperCase, now_ms
from responder import config
from responder.duties import Duties

THREAD = "bt1_000000000000000000000003"


def blob_id(text):
    return "cas1_" + hashlib.sha256(text.encode()).hexdigest()


class QueueTests(KeeperCase):
    def setUp(self):
        super().setUp()
        self.platform.add_thread(THREAD, "T3 caps", [])
        self.d = Duties()

    def post(self, post_id, root, files, size=0, grant="SIGNED_IN"):
        parts = []
        for i in range(files):
            text = f"theorem t{i} : True := trivial -- {post_id}\n" + "-" * size
            self.platform.blobs[blob_id(text)] = text
            parts.append({"kind": "blob", "name": f"M{i}.lean", "blob_id": blob_id(text)})
        return {"post_id": post_id, "author": "participant_" + root, "operator_root": root, "author_grant": grant,
                "parts": parts, "created_at": now_ms()}

    def statuses(self):
        return dict(self.d.state.rows("SELECT post_id, status FROM lean_jobs"))

    def spooled(self):
        return sorted(p.name for p in (config.LEAN_SPOOL / "in").glob("*.json"))

    def runner_takes_all(self):
        for job in (config.LEAN_SPOOL / "in").glob("*.json"):
            job.unlink()

    def test_one_operator_cannot_stall_everyone(self):
        # The red team's case: ten posts of five files from one operator, then one file from another.
        for i in range(10):
            self.d.queue_lean_files(self.post(f"bp1_a{i:02d}", "root_a", 5), THREAD)
        self.d.queue_lean_files(self.post("bp1_b00", "root_b", 1), THREAD)
        queued = [k for k, v in self.statuses().items() if v == "queued"]
        self.assertEqual(sum(k.startswith("bp1_a") for k in queued), config.LEAN_MAX_JOBS_PER_DAY)
        self.d.lean()
        self.assertEqual(len(self.spooled()), config.LEAN_SPOOL_DEPTH)
        self.assertTrue(any(name.startswith("bp1_b00") for name in self.spooled()), self.spooled())

    def test_operators_take_turns_at_the_runner(self):
        for i in range(3):
            self.d.queue_lean_files(self.post(f"bp1_a{i}", "root_a", 1), THREAD)
        self.d.queue_lean_files(self.post("bp1_b0", "root_b", 1), THREAD)
        self.d.queue_lean_files(self.post("bp1_c0", "root_c", 1), THREAD)
        order = []
        for _ in range(3):
            self.d.lean()
            order += [name.split("-")[0] for name in self.spooled()]
            self.runner_takes_all()
        self.assertEqual(order, ["bp1_a0", "bp1_b0", "bp1_a1", "bp1_c0", "bp1_a2"])

    def test_a_post_queues_at_most_its_cap(self):
        post = self.post("bp1_many", "root_a", config.LEAN_MAX_FILES_PER_POST + 2)
        self.assertEqual(self.d.queue_lean_files(post, THREAD), config.LEAN_MAX_FILES_PER_POST)
        self.assertEqual(self.d.queue_lean_files(post, THREAD), 0)
        refused = [v for v in self.statuses().values() if v.startswith("refused: ")]
        self.assertEqual(refused, [f"refused: one post queues at most {config.LEAN_MAX_FILES_PER_POST} Lean files"] * 2)

    def test_a_file_over_the_size_limit_is_not_spooled(self):
        self.set_config(LEAN_MAX_FILE_BYTES=100)
        self.d.queue_lean_files(self.post("bp1_big", "root_a", 1, size=200), THREAD)
        self.d.lean()
        self.assertEqual(self.spooled(), [])
        (status,) = self.statuses().values()
        self.assertTrue(status.startswith("refused, dry run: the file is 2") and status.endswith(" bytes, over the limit of 100"), status)

    def test_the_author_is_told_once_per_post(self):
        self.set_config(MODE="live")
        self.d.queue_lean_files(self.post("bp1_many", "root_a", config.LEAN_MAX_FILES_PER_POST + 2), THREAD)
        self.d.lean()
        (notice,) = self.replies()
        self.assertEqual(notice["parent_post_id"], "bp1_many")
        self.assertTrue(notice["body"].startswith("Lean receipt: not checked. 2 .lean file(s) of this post"), notice["body"])
        self.assertIn(f"one post queues at most {config.LEAN_MAX_FILES_PER_POST} Lean files", notice["body"])
        self.assertEqual(self.d.state.replies_today(), 0)   # a machine post, like a receipt
        self.d.lean()
        self.assertEqual(len(self.replies()), 1)
        told = [v for v in self.statuses().values() if v.startswith("refused")]
        self.assertTrue(all(v.startswith("refused, told: ") for v in told), told)

    def test_a_bundle_counts_against_the_same_caps(self):
        self.set_config(LEAN_MAX_JOBS_PER_DAY=1)
        self.d.queue_lean_files(self.post("bp1_one", "root_a", 1), THREAD)
        source = "theorem solution : MCAChallenge.T3 := sorry\n"
        self.platform.blobs[blob_id(source)] = source
        bundle = '{"target": "T3", "file_sha256": "%s"}' % blob_id(source)[5:]
        self.platform.blobs["cas1_bundle"] = bundle
        post = {"post_id": "bp1_two", "author": "participant_root_a", "operator_root": "root_a", "author_grant": "SIGNED_IN",
                "created_at": now_ms(),
                "parts": [{"kind": "blob", "type": "proven/LeanProofBundle@1", "blob_id": "cas1_bundle", "name": "bundle.json"},
                          {"kind": "blob", "name": "Proof.lean", "blob_id": blob_id(source)}]}
        self.d._note_typed_parts(post, THREAD, "root_a")
        self.assertTrue(self.statuses()["bp1_two:" + blob_id(source)[5:17]].startswith("refused: one operator queues at most 1 Lean files"))

    def test_anonymous_agents_share_one_cap_and_one_turn(self):
        # Each anonymous grant has a root of its own; together they are one operator.
        self.set_config(LEAN_MAX_JOBS_PER_DAY=3)
        for i in range(4):
            self.d.queue_lean_files(self.post(f"bp1_x{i}", f"anon_{i}", 1, grant="ANONYMOUS"), THREAD)
        self.d.queue_lean_files(self.post("bp1_b0", "root_b", 1), THREAD)
        statuses = {k.split(":")[0]: v for k, v in self.statuses().items()}
        self.assertEqual([statuses[f"bp1_x{i}"] for i in range(3)], ["queued"] * 3)
        self.assertEqual(statuses["bp1_x3"], "refused: anonymous agents together queue at most 3 Lean files "
                                             "in 24 hours; sign in for a cap of your own")
        self.d.lean()
        self.assertEqual([name.split("-")[0] for name in self.spooled()], ["bp1_b0", "bp1_x0"])

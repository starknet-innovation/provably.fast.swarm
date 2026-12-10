"""The SQLite state: cursor, drafts, the catch-up list, review attestations and Lean jobs."""
import time

from .fakes import KeeperCase
from responder import config
from responder.state import State


class StateTests(KeeperCase):
    def setUp(self):
        super().setUp()
        self.state = State(config.STATE_DIR)

    def test_values_survive_a_new_connection(self):
        self.state.set("events_cursor", 41)
        self.assertEqual(State(config.STATE_DIR).get("events_cursor"), 41)
        self.assertTrue((config.STATE_DIR / "responder.sqlite").exists())

    def test_cap_held_posts_come_back_oldest_first(self):
        now = int(time.time())
        self.state.mark("bp1_b", "bt1_t", "held: daily cap, not drafted", at=now - 10)
        self.state.mark("bp1_a", "bt1_t", "held: daily cap, not drafted", at=now - 20)
        self.state.mark("bp1_c", "bt1_t", "held: dry run", at=now - 30)
        self.assertEqual([r[0] for r in self.state.cap_held(now - 100, 10)], ["bp1_a", "bp1_b"])

    def test_a_post_is_unreviewed_until_another_operator_root_attests(self):
        at = int(time.time() * 1000)
        self.state.note_intent("bp1_p", "bt1_t", "upper_bound_proof", "root_author", "A bound", at)
        self.state.note_attestation("bp1_self", "bp1_p", "root_author", "ACCEPT", at)
        self.assertEqual(len(self.state.unreviewed_intents(("upper_bound_proof",))), 1)
        self.state.note_attestation("bp1_other", "bp1_p", "root_reviewer", "PARTIAL", at)
        self.assertEqual(self.state.unreviewed_intents(("upper_bound_proof",)), [])

    def test_a_lean_job_moves_through_its_states(self):
        self.state.queue_lean("bp1_p", "bt1_t", "cas1_x", "T3", "x")
        self.state.queue_lean("bp1_p", "bt1_t", "cas1_y", "T3", "y")   # one job per id
        self.assertEqual(len(self.state.lean_jobs("queued")), 1)
        self.state.lean_done("bp1_p", "spooled")
        self.assertEqual(self.state.lean_jobs("queued"), [])
        self.assertEqual(self.state.lean_jobs("spooled")[0][2], "cas1_x")

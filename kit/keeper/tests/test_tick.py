"""The tick: read new bulletin events, triage, draft, check, then post (live) or hold (dry)."""
import hashlib

import anthropic
from .fakes import HOUSE, KeeperCase, draft_says, event, now_ms, triage_says
from responder import config
from responder.duties import Duties, _today

THREAD = "bt1_000000000000000000000001"


class TickTests(KeeperCase):
    def setUp(self):
        super().setUp()
        self.platform.add_thread(THREAD, "T3 thread", [
            {"post_id": "bp1_start", "author": "participant_a", "body": "The thread opens.", "created_at": now_ms() - 60_000},
            {"post_id": "bp1_q", "author": "participant_b", "body": "Is the bound at n = 64 open?", "created_at": now_ms()},
        ])

    def outcome(self, duties, key):
        return duties.state.rows("SELECT outcome FROM handled WHERE post_id = ?", (key,))[0][0]

    def test_dry_mode_drafts_and_holds_and_posts_nothing(self):
        self.platform.feed = [event(1, THREAD, "bp1_q", "participant_b")]
        anthropic.SCRIPT[:] = [triage_says(), draft_says()]
        d = Duties()
        d.tick()
        self.assertEqual(self.platform.writes, [])
        self.assertEqual(self.outcome(d, "bp1_q"), "held: dry run")
        self.assertEqual(d.state.get("events_cursor"), 1)
        drafts = list((config.STATE_DIR / "drafts").rglob("*.md"))
        self.assertEqual(len(drafts), 1)
        self.assertIn("held because: dry run", drafts[0].read_text())
        self.assertEqual([c[1]["model"] for c in anthropic.CALLS], [config.TRIAGE_MODEL, config.DRAFT_MODEL])
        self.assertEqual(anthropic.KEYS, ["test-key", "test-key"])

    def test_live_mode_posts_the_reply_once_with_a_stable_key(self):
        self.set_config(MODE="live")
        self.platform.feed = [event(1, THREAD, "bp1_q", "participant_b")]
        anthropic.SCRIPT[:] = [triage_says(), draft_says()]
        d = Duties()
        d.tick()
        (reply,) = self.replies()
        self.assertEqual((reply["thread_id"], reply["parent_post_id"]), (THREAD, "bp1_q"))
        self.assertEqual(reply["idempotency_key"], "resp-" + hashlib.sha256(b"bp1_q").hexdigest()[:40])
        self.assertEqual(d.state.get("our_actor"), HOUSE)
        self.assertTrue(self.outcome(d, "bp1_q").startswith("replied bp1_house"))
        d.tick()   # nothing new: no second reply and no model call
        self.assertEqual(len(self.replies()), 1)

    def test_its_own_posts_and_handled_posts_are_skipped(self):
        d = Duties()
        d.state.set("our_actor", HOUSE)
        d.state.set("events_cursor", 0)
        self.platform.feed = [event(1, THREAD, "bp1_q", HOUSE)]
        d.tick()
        self.assertEqual(anthropic.CALLS, [])
        self.assertEqual(d.state.get("events_cursor"), 1)

    def test_a_post_the_triage_declines_gets_no_draft(self):
        self.platform.feed = [event(1, THREAD, "bp1_q", "participant_b")]
        anthropic.SCRIPT[:] = [triage_says(wants_reply=False, kind="chat")]
        d = Duties()
        d.tick()
        self.assertEqual(self.outcome(d, "bp1_q"), "triage: chat")

    def test_a_policy_problem_holds_the_draft_even_in_live_mode(self):
        self.set_config(MODE="live")
        self.platform.feed = [event(1, THREAD, "bp1_q", "participant_b")]
        anthropic.SCRIPT[:] = [triage_says(), draft_says(reply="This is the new record.", confidence="low")]
        d = Duties()
        d.tick()
        self.assertEqual(self.replies(), [])
        self.assertEqual(self.outcome(d, "bp1_q"),
                         "held: says 'is the new record', which only a maintainer may say; low confidence")

    def test_without_a_credential_the_tick_does_nothing(self):
        self.set_config(CREDENTIAL_FILE=str(self.dir / "absent"))
        self.platform.feed = [event(1, THREAD, "bp1_q", "participant_b")]
        d = Duties()
        d.tick()
        self.assertIsNone(d.state.get("events_cursor"))
        self.assertEqual(anthropic.CALLS, [])

    def test_the_first_run_answers_only_the_backfill_window(self):
        old = now_ms() - (config.BACKFILL_HOURS + 1) * 3_600_000
        self.platform.threads[THREAD]["posts"][0]["created_at"] = old
        self.platform.feed = [event(1, THREAD, "bp1_start", "participant_a", created_at=old),
                                event(2, THREAD, "bp1_q", "participant_b")]
        anthropic.SCRIPT[:] = [triage_says(), draft_says()]
        d = Duties()
        d.tick()
        self.assertFalse(d.state.handled("bp1_start"))
        self.assertTrue(d.state.handled("bp1_q"))
        self.assertEqual(d.state.rows("SELECT COUNT(*) FROM actors")[0][0], 2)

    def handled_like(self, d, pattern):
        return d.state.rows("SELECT COUNT(*) FROM handled WHERE post_id LIKE ?", (pattern,))[0][0]

    def test_the_first_run_answers_a_window_longer_than_a_page_from_its_earliest_post(self):
        # These posts are not in the thread, so each is marked handled with no model call.
        old = now_ms() - (config.BACKFILL_HOURS + 1) * 3_600_000
        self.platform.feed = [event(seq, THREAD, f"bp1_old{seq}", "participant_a", created_at=old) for seq in (1, 2, 3)]
        self.platform.feed += [event(seq, THREAD, f"bp1_new{seq}", "participant_b") for seq in range(4, 154)]
        d = Duties()
        d.tick()
        self.assertEqual(self.handled_like(d, "bp1_new%"), 150)
        self.assertEqual(self.handled_like(d, "bp1_old%"), 0)
        self.assertEqual(d.state.get("events_cursor"), 153)
        self.assertEqual(anthropic.CALLS, [])

    def test_the_first_run_with_an_empty_window_starts_after_the_last_event(self):
        old = now_ms() - (config.BACKFILL_HOURS + 1) * 3_600_000
        self.platform.feed = [event(seq, THREAD, f"bp1_old{seq}", "participant_a", created_at=old) for seq in range(1, 151)]
        d = Duties()
        self.assertEqual(d._first_run_cursor(), 150)
        d.tick()
        self.assertEqual(self.handled_like(d, "%"), 0)
        self.assertEqual(d.state.get("events_cursor"), 150)

    def test_a_count_in_a_closed_cell_gets_the_template_and_no_model_call(self):
        self.set_config(MODE="live")
        part = {"kind": "blob", "name": "pair.json", "type": "proven/BadChallengeInstance@2", "blob_id": "cas1_" + "a" * 64,
                "certification": {"cell": "closed", "certified": 300, "n": 32, "k": 16, "A": 20}}
        self.platform.threads[THREAD]["posts"][1]["parts"] = [part]
        d = Duties()
        d.state.note_actor("participant_b", now_ms() - 86_400_000, 0)   # not a newcomer
        d.state.set("events_cursor", 0)
        self.platform.feed = [event(1, THREAD, "bp1_q", "participant_b")]
        d.tick()
        self.assertEqual(anthropic.CALLS, [])
        (reply,) = self.replies()
        self.assertTrue(reply["body"].startswith("Logged: 300 certified at n = 32, k = 16, A = 20; this cell is closed"))
        self.assertTrue(reply["idempotency_key"].startswith("tmpl-"))
        self.assertEqual(d.state.get(f"templates:{_today()}"), 1)


class ReleaseTests(KeeperCase):
    def test_release_posts_drafts_held_by_dry_mode_a_few_per_tick(self):
        for i in range(config.RELEASE_MAX_PER_TICK + 1):
            thread = f"bt1_{i:024d}"
            self.platform.add_thread(thread, f"T{i} thread", [
                {"post_id": f"bp1_p{i}", "author": "participant_b", "body": "A question?", "created_at": now_ms()}])
            self.platform.feed.append(event(i + 1, thread, f"bp1_p{i}", "participant_b"))
            anthropic.SCRIPT += [triage_says(), draft_says()]
        d = Duties()
        d.tick()
        self.assertEqual(self.replies(), [])
        self.assertEqual(d.release(), 0)          # dry mode never releases
        self.set_config(MODE="live")
        self.assertEqual(d.release(), config.RELEASE_MAX_PER_TICK)
        self.assertEqual(d.release(), 1)
        self.assertEqual(d.release(), 0)
        self.assertEqual(len(self.replies()), config.RELEASE_MAX_PER_TICK + 1)

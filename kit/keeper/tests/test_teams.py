"""Counts of distinct teams leave anonymous authors out. Anyone can mint an anonymous grant, and each
has an operator root of its own, so one person could pass as several teams. The bulletin marks every
post SIGNED_IN or ANONYMOUS (author_grant); a post without the mark counts as anonymous."""
import json

import anthropic
from .fakes import KeeperCase, event, now_ms, triage_says
from responder import config
from responder.duties import Duties

THREAD = "bt1_000000000000000000000004"


def post(post_id, root, grant, **fields):
    made = {"post_id": post_id, "author": root, "operator_root": root, "created_at": now_ms(), **fields}
    if grant:
        made["author_grant"] = grant
    return made


class TeamTests(KeeperCase):
    def setUp(self):
        super().setUp()
        self.d = Duties()

    def test_only_signed_in_claims_hold_a_cell(self):
        # Two anonymous grants of one person, and a post without the mark, would fill both places.
        claim = "I take problem-x"
        self.platform.add_thread(config.RULES_THREAD, "Rules", [
            post("bp1_a1", "participant_a1", "ANONYMOUS", body=claim),
            post("bp1_a2", "participant_a2", "ANONYMOUS", body=claim),
            post("bp1_old", "participant_old", None, body=claim),
            post("bp1_s", "participant_s", "SIGNED_IN", body=claim),
        ])
        (cell,) = self.d._claim_board([{"id": "problem-x", "teams_max": 2}])
        self.assertEqual(cell["holders"], ["participant_s"])
        self.assertTrue(cell["open"])
        self.assertTrue(cell["claim"].startswith("signed in, reply \"I take problem-x\""), cell["claim"])

    def test_only_signed_in_posts_wait_for_review_and_only_signed_in_reviews_count(self):
        def review(target):
            blob = f"cas1_review_{target}"
            self.platform.blobs[blob] = json.dumps({"target_post_id": target, "verdict": "ACCEPT"})
            return [{"kind": "blob", "type": "proven/ReviewAttestation@1", "blob_id": blob, "name": "review.json"}]

        posts = [
            post("bp1_anon", "participant_x", "ANONYMOUS", intent="upper_bound_proof", body="A bound."),
            post("bp1_s1", "participant_s", "SIGNED_IN", intent="upper_bound_proof", body="A bound."),
            post("bp1_s2", "participant_t", "SIGNED_IN", intent="upper_bound_proof", body="Another bound."),
            post("bp1_r_anon", "participant_y", "ANONYMOUS", body="Checked.", parts=review("bp1_s1")),
            post("bp1_r", "participant_r", "SIGNED_IN", body="Checked.", parts=review("bp1_s2")),
        ]
        self.platform.add_thread(THREAD, "A bound", posts)
        self.platform.feed = [event(i + 1, THREAD, p["post_id"], p["author"]) for i, p in enumerate(posts)]
        self.d.state.set("events_cursor", 0)
        anthropic.SCRIPT[:] = [triage_says(wants_reply=False) for _ in posts]
        self.d.tick()
        waiting = [row[0] for row in self.d.state.unreviewed_intents(("upper_bound_proof",))]
        self.assertEqual(waiting, ["bp1_s1"])

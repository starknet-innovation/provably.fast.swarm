"""The job entry the container runs, and the runner on the evaluator host that feeds it."""
from __future__ import annotations

import base64
import importlib.util
import io
import json
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from falcon1024_eval import attack, job, score  # noqa: E402

RUNNER = ROOT.parent / "runner"
# The runner and the hammer run on the evaluator host, and the public repository holds runner/ back:
# there their tests skip with this reason. The internal repository has runner/, and they run.
NO_RUNNER = "" if RUNNER.is_dir() else "runner/ is not in this checkout (the public repository holds it back)"
if not NO_RUNNER:
    _spec = importlib.util.spec_from_file_location("falcon1024_evald", RUNNER / "falcon1024_evald.py")
    runner = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(runner)

HELD_OUT = {"schema": "provably.fast/falcon1024-held-out/1",
            "cases": [{"message": "0x5", "public_key": ["0x1"], "signature": ["0x2"], "blocks": 9}]}
VECTOR = {"message": "0x1234", "public_key": ["0x1", "0x2"], "signature": ["0x3"]}


def options(argv: list[str]) -> dict:
    out, index = {}, 0
    while index < len(argv):
        if index + 1 < len(argv) and not argv[index + 1].startswith("--"):
            out[argv[index]] = argv[index + 1]
            index += 2
        else:
            out[argv[index]] = True
            index += 1
    return out


class Job(unittest.TestCase):
    def test_a_score_job_hands_its_inputs_to_the_scorer(self):
        seen = {}

        def scorer(argv):
            args = options(argv)
            seen.update(patch=Path(args["--patch"]).read_bytes(), offline=args["--offline"],
                        hidden=json.loads(Path(args["--hidden"]).read_text()),
                        corpus=json.loads(Path(args["--corpus"]).read_text()))
            Path(args["--out"]).write_text(json.dumps({"schema": score.SCHEMA, "verdict": "ACCEPTED",
                                                       "reason_code": "SCORED", "score_l2_gas": 7}))
            return 0

        with mock.patch.object(score, "main", scorer), tempfile.TemporaryDirectory() as root:
            result = job.run({"kind": "SCORE", "patch_base64": base64.b64encode(b"diff").decode(),
                              "hidden": HELD_OUT, "corpus": [VECTOR]}, Path(root))
        self.assertEqual(result["score_l2_gas"], 7)
        self.assertEqual(seen, {"patch": b"diff", "offline": True, "hidden": HELD_OUT,
                                "corpus": {"cases": [VECTOR]}})

    def test_an_attack_job_passes_its_limit_only_when_there_is_one(self):
        calls = []

        def attacker(argv):
            args = options(argv)
            calls.append((args.get("--max-valid-gas"), Path(args["--patch"]).read_bytes()))
            Path(args["--out"]).write_text(json.dumps({"schema": attack.SCHEMA, "verdict": "NO_BREAK",
                                                       "reason_code": "AGREES"}))
            return 0

        with mock.patch.object(attack, "main", attacker), tempfile.TemporaryDirectory() as root:
            job.run({"kind": "ATTACK", "patch_base64": "", "vector": VECTOR, "max_valid_gas": 50}, Path(root))
            Path(root, "b").mkdir()
            job.run({"kind": "ATTACK", "patch_base64": "", "vector": VECTOR, "max_valid_gas": None}, Path(root, "b"))
        self.assertEqual(calls, [("50", b""), (None, b"")])

    def test_a_missing_result_is_the_evaluators_failure(self):
        with mock.patch.object(attack, "main", lambda argv: 2), tempfile.TemporaryDirectory() as root:
            result = job.run({"kind": "ATTACK", "vector": VECTOR}, Path(root))
        self.assertEqual((result["schema"], result["verdict"]), (attack.SCHEMA, "INFRASTRUCTURE_FAILED"))
        with tempfile.TemporaryDirectory() as root, self.assertRaises(ValueError):
            job.run({"kind": "OTHER"}, Path(root))


@unittest.skipIf(NO_RUNNER, NO_RUNNER)
class Runner(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.object(runner, "log", lambda *args, **kwargs: None)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_bundles_carry_what_each_kind_needs(self):
        scored = runner.bundle({"kind": "SCORE", "patch_base64": "cA==", "corpus": [VECTOR]}, HELD_OUT)
        self.assertEqual(scored, {"kind": "SCORE", "patch_base64": "cA==", "hidden": HELD_OUT, "corpus": [VECTOR]})
        baseline = runner.bundle({"kind": "ATTACK", "vector": VECTOR, "target": None,
                                  "baseline_max_valid_gas": 51_000_000}, None)
        self.assertEqual((baseline["patch_base64"], baseline["max_valid_gas"]), ("", 51_000_000))
        record = runner.bundle({"kind": "ATTACK", "vector": VECTOR,
                                "target": {"job_id": "fk_1", "patch_base64": "cQ==", "max_valid_gas": 40}}, None)
        self.assertEqual((record["patch_base64"], record["max_valid_gas"]), ("cQ==", 40))

    def test_the_result_is_the_last_line_and_must_match_its_kind(self):
        line = json.dumps({"schema": score.SCHEMA, "verdict": "REJECTED", "reason_code": "CHECK_FAILED"})
        self.assertEqual(runner.outcome("SCORE", 0, f"noise\n{line}\n\n".encode())["reason_code"], "CHECK_FAILED")
        self.assertEqual(runner.outcome("ATTACK", 0, line.encode())["reason_code"], "RESULT_SCHEMA_MISMATCH")
        self.assertEqual(runner.outcome("SCORE", 1, b"")["reason_code"], "NO_RESULT")
        self.assertEqual(runner.outcome("SCORE", None, b"")["reason_code"], "RUNNER_TIMEOUT")
        self.assertEqual(runner.container_name({"job_id": "fk_ab/../x", "attempt_number": 2}),
                         "falcon1024-job-fk_ab..x-2")

    def test_a_claimed_job_is_run_and_its_result_posted(self):
        posts = []

        def call(path, body, token, timeout=60):
            posts.append((path, body))
            return {"state": "DONE"}

        line = json.dumps({"schema": score.SCHEMA, "verdict": "ACCEPTED", "reason_code": "SCORED",
                           "score_l2_gas": 48_000_000})
        seen = {}

        def container(name, payload):
            seen.update(name=name, payload=json.loads(payload))
            return 0, f"summary\n{line}\n".encode(), b""

        with tempfile.TemporaryDirectory() as root:
            held = Path(root, "held-out.json")
            held.write_text(json.dumps(HELD_OUT))
            claimed = {"job_id": "fk_1", "fence": "f" * 36, "kind": "SCORE", "attempt_number": 1,
                       "patch_base64": "", "corpus": []}
            with mock.patch.object(runner, "HELD_OUT", held), mock.patch.object(runner, "call", call), \
                    mock.patch.object(runner, "run_container", container):
                runner.serve(claimed, "t" * 40)
        self.assertEqual(seen["name"], "falcon1024-job-fk_1-1")
        self.assertEqual(seen["payload"]["hidden"], HELD_OUT)
        self.assertEqual(posts, [("/api/evaluator/falcon1024/jobs/fk_1/result",
                                  {"fence": "f" * 36, "result": json.loads(line)})])

    def test_a_refused_result_becomes_the_evaluators_failure(self):
        posts = []

        def call(path, body, token, timeout=60):
            posts.append(body["result"]["reason_code"])
            if len(posts) == 1:
                raise urllib.error.HTTPError(path, 400, "invalid", None, io.BytesIO(b"{}"))
            return {"state": "QUEUED"}

        claimed = {"job_id": "fk_2", "fence": "f" * 36, "kind": "ATTACK"}
        with mock.patch.object(runner, "call", call):
            runner.post_result(claimed, {"schema": attack.SCHEMA, "verdict": "BREAK", "reason_code": "X"}, "t" * 40)
        self.assertEqual(posts, ["X", "RESULT_REFUSED"])


if not NO_RUNNER:
    _hammer_spec = importlib.util.spec_from_file_location("falcon1024_hammer", RUNNER / "falcon1024_hammer.py")
    hammer = importlib.util.module_from_spec(_hammer_spec)
    _hammer_spec.loader.exec_module(hammer)


@unittest.skipIf(NO_RUNNER, NO_RUNNER)
class HammerReplayTests(unittest.TestCase):
    """Past breaks' inputs go against the standing record first; one the record accepts is sent."""

    def test_each_distinct_break_input_is_judged_and_the_first_break_is_sent(self):
        board = {"breaks": [{"job_id": "xx_a", "vector_digest": "1" * 64}, {"job_id": "xx_b", "vector_digest": "1" * 64},
                            {"job_id": "xx_c", "vector_digest": "2" * 64}, {"job_id": "xx_d"}]}
        fetched, judged, sent = [], [], []
        def request(path, body=None, token=None):
            fetched.append(path)
            return json.dumps({"message": "0x1", "public_key": ["0x2"], "signature": [path[-8:]]}).encode()
        def judge(patch, vector, max_valid_gas, name):
            judged.append((vector["signature"][0], max_valid_gas))
            return {"verdict": "NO_BREAK", "reason_code": "AGREES"} if len(judged) == 1 else \
                {"verdict": "BREAK", "reason_code": "ACCEPTS_INVALID"}
        with mock.patch.multiple(hammer, request=request, judge=judge, send=lambda *a: sent.append(a), log=lambda *a, **k: None):
            self.assertTrue(hammer.replay(board, "xx_record0000000", b"patch", 123))
        # One fetch and one judgement per distinct digest; a break without a digest is skipped.
        self.assertEqual(fetched, ["/api/participation/falcon1024/breaks/xx_a/vector", "/api/participation/falcon1024/breaks/xx_c/vector"])
        self.assertEqual([j[1] for j in judged], [123, 123])
        self.assertEqual(len(sent), 1)
        target, found, seed = sent[0]
        self.assertEqual((target, found["case"], found["reason_code"]), ("xx_record0000000", "replay of xx_c", "ACCEPTS_INVALID"))
        self.assertEqual(found["vector"]["signature"], ["c/vector"])
        self.assertEqual(seed, int("2" * 15, 16))

    def test_a_record_that_rejects_every_past_input_is_left_to_the_fuzz(self):
        board = {"breaks": [{"job_id": "xx_a", "vector_digest": "3" * 64}]}
        with mock.patch.multiple(hammer, request=lambda *a, **k: b'{"message": "0x1", "public_key": ["0x2"], "signature": ["0x3"]}',
                                 judge=lambda *a: {"verdict": "NO_BREAK", "reason_code": "AGREES"}, send=mock.Mock(), log=lambda *a, **k: None):
            self.assertFalse(hammer.replay(board, "xx_record0000000", b"patch", None))
            hammer.send.assert_not_called()

    def test_jobs_waiting_for_their_lead_do_not_hold_the_hammer(self):
        boards = [{"queue": {"queued": 3, "running": 0, "waiting_for_lead": 3}, "record": None, "baseline": None},
                  {"queue": {"queued": 3, "running": 0, "waiting_for_lead": 2}, "record": None, "baseline": None}]
        logged = []
        for board in boards:
            with mock.patch.multiple(hammer, request=lambda *a, **k: json.dumps(board).encode(),
                                     log=lambda event, **fields: logged.append((event, fields.get("reason")))):
                hammer.main()
        # All waiting on leads: the hammer goes on (to find no record); one claimable: it skips.
        self.assertEqual(logged, [("SKIPPED", "NO_RECORD"), ("SKIPPED", "JOBS_WAITING")])


if __name__ == "__main__":
    unittest.main()

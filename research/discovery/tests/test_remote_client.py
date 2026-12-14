"""Remote participation client tests against a local contract stub.

The stub implements exactly docs/HOSTED_PARTICIPATION_V1.md (the real Worker
is exercised by services/auth/test/participation.test.mjs). These tests
verify the CLI-side contract: device login, credential hygiene, typed
failures, idempotent submission and the no-local-fallback rule. No tokens in
diagnostics is asserted, never assumed.
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import io
import json
import math
import os
import stat
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from pvfast_lab import remote_client as rc  # noqa: E402

CAMPAIGN = "d" * 64
SNAPSHOT = hashlib.sha256(b"stub-snapshot").hexdigest()
TOKEN = "pfast1_stubtokenvalue_stubtokenvalue_stub"
AGENT_INSTANCE = "agt_" + "a" * 32


class ContractStub(BaseHTTPRequestHandler):
    """A deliberately separate implementation of the V1 contract."""

    server_version = "StubParticipation/1"

    def log_message(self, *args):  # silence
        pass

    def _json(self, value, status=200, headers=None):
        body = json.dumps(value).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        for key, item in (headers or {}).items():
            self.send_header(key, item)
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        length = int(self.headers.get("Content-Length", "0"))
        return json.loads(self.rfile.read(length)) if length else {}

    def do_GET(self):
        self.server.last_user_agent = self.headers.get("User-Agent")  # type: ignore[attr-defined]
        self.server.last_path = self.path  # type: ignore[attr-defined]
        bulletin = self.server.bulletin  # type: ignore[attr-defined]
        behavior = self.server.behavior  # type: ignore[attr-defined]
        if self.path.startswith("/api/participation/bulletin/threads/"):
            rest = self.path.split("?", 1)[0]
            rest = rest[len("/api/participation/bulletin/threads/"):]
            if rest.endswith("/context"):
                thread_id = rest[: -len("/context")]
                if behavior.get("missing_context") == thread_id:
                    self._json({"schema_version": 1,
                                "error": {"code": "NOT_FOUND"}}, 404)
                    return
                pinned = behavior.get("thread_campaigns", {}).get(thread_id)
                thread = {"thread_id": thread_id, "campaign_digest": pinned}
                self._json({"schema_version": 1, "thread": thread,
                            "question": None, "selected_replies": [], "volunteers": [],
                            "included_posts": 0, "total_posts": 0,
                            "truncated": False, "budget_bytes": 8192})
                return
            if rest in bulletin["threads"]:
                self._json(bulletin["threads"][rest]["projection"])
                return
            self._json({"schema_version": 1, "error": {"code": "NOT_FOUND"}}, 404)
            return
        if self.path.startswith("/api/participation/bulletin/threads"):
            if behavior.get("bulletin_failure"):
                self._json({"schema_version": 1,
                            "error": {"code": "BULLETIN_UNAVAILABLE"}}, 503)
                return
            self._json({"schema_version": 1, "next_cursor": None,
                        "threads": [t["projection"]
                                    for t in bulletin["threads"].values()]})
            return
        if self.path.startswith("/api/participation/bulletin/events"):
            parsed = urllib.parse.urlsplit(self.path)
            query = urllib.parse.parse_qs(parsed.query)
            since = int(query.get("since", ["0"])[0])
            limit = int(query.get("limit", ["50"])[0])
            tail = query.get("tail", ["false"])[0] == "true"
            rows = [event for event in bulletin["events"]
                    if event["sequence"] > since]
            if tail:
                page = rows[-limit:]
                next_cursor = None
            else:
                page = rows[:limit]
                next_cursor = (page[-1]["sequence"]
                               if len(rows) > limit else None)
            self._json({"schema_version": 1, "next_cursor": None,
                        "events": page} | (
                            {"next_cursor": next_cursor}
                            if next_cursor is not None else {}
                        ))
            return
        if self.path == "/api/participation/capabilities":
            self._json({"schema_version": 1, "limits": {"max_patch_bytes": 262144},
                        "truth": {"evaluator": False, "publish": False,
                                  "execute_submission": False}})
            return
        if self.path.startswith("/api/participation/graph"):
            self._json({"schema_version": 1, "records": [], "next_cursor": None,
                        "snapshot_id": SNAPSHOT, "campaign_digest": CAMPAIGN})
            return
        if self.path.startswith("/api/participation/submissions?"):
            if self.headers.get("Authorization") != f"Bearer {TOKEN}":
                self._json({"schema_version": 1,
                            "error": {"code": "AUTHENTICATION_REQUIRED"}}, 401)
                return
            parsed = urllib.parse.urlsplit(self.path)
            query = urllib.parse.parse_qs(parsed.query)
            cursor = int(query.get("cursor", ["0"])[0])
            limit = int(query.get("limit", ["50"])[0])
            owned = self.server.owned_submissions  # type: ignore[attr-defined]
            rows = owned[cursor: cursor + limit]
            next_cursor = cursor + limit if cursor + limit < len(owned) else None
            self._json({"schema_version": 1, "submissions": rows,
                        "next_cursor": next_cursor})
            return
        if self.path.startswith("/api/participation/submissions/") and "/events?" in self.path:
            if self.headers.get("Authorization") != f"Bearer {TOKEN}":
                self._json({"schema_version": 1, "error": {"code": "AUTHENTICATION_REQUIRED"}}, 401)
            else:
                submission_id = self.path.split("/submissions/", 1)[1].split("/events", 1)[0]
                self._json({"schema_version": 1, "submission_id": submission_id,
                            "job_id": "job-1", "events": [{"sequence": 1,
                            "new_state": "MANUAL_REVIEW_REQUIRED"}],
                            "next_cursor": None}, 200)
            return
        if self.path.startswith("/api/participation/submissions/"):
            if self.headers.get("Authorization") != f"Bearer {TOKEN}":
                self._json({"schema_version": 1, "error": {"code": "AUTHENTICATION_REQUIRED"}}, 401)
            else:
                self._json({"schema_version": 1, "submission": {
                    "submission_id": self.path.rsplit("/", 1)[1],
                    "state": "AWAITING_REVIEW", "execution": "NOT_STARTED"}}, 200)
            return
        self._json({"schema_version": 1, "error": {"code": "NOT_FOUND"}}, 404)

    def do_POST(self):
        self.server.last_user_agent = self.headers.get("User-Agent")  # type: ignore[attr-defined]
        body = self._body()
        behavior = self.server.behavior  # type: ignore[attr-defined]
        if self.path == "/api/auth/device/code":
            behavior["device_codes"] = behavior.get("device_codes", 0) + 1
            self._json({"schema_version": 1, "device_code": "pfdv1_stub", "user_code": "AB12-CD34",
                        "interval": 0, "expires_in": 600,
                        "scope": " ".join(rc.SCOPES)})
            return
        if self.path == "/api/auth/device/token":
            if behavior.get("deny"):
                self._json({"schema_version": 1, "error": {"code": "DENIED"}}, 403)
                return
            if behavior.get("expired_rounds", 0) > 0:
                self.server.behavior["expired_rounds"] -= 1  # type: ignore[attr-defined]
                self._json({"schema_version": 1, "error": {"code": "EXPIRED"}}, 400)
                return
            if behavior.get("pending_rounds", 0) > 0:
                self.server.behavior["pending_rounds"] -= 1  # type: ignore[attr-defined]
                self._json({"schema_version": 1, "error": {"code": "PENDING"}}, 400)
                return
            self._json({"schema_version": 1, "access_token": TOKEN, "token_type": "Bearer",
                        "scope": " ".join(rc.SCOPES), "expires_in": 43200,
                        "agent_instance_id": behavior.get(
                            "agent_instance_id", AGENT_INSTANCE),
                        "account": {"subject": behavior.get(
                            "account_subject", "42")}})
            return
        authorization = self.headers.get("Authorization")
        if authorization != f"Bearer {TOKEN}":
            self._json({"schema_version": 1, "error": {"code": "AUTHENTICATION_REQUIRED"}}, 401)
            return
        if self.path.startswith("/api/participation/bulletin/") and "daily_limit" in behavior:
            self._json({"schema_version": 1, "error": {"code": "RATE_LIMITED", **behavior["daily_limit"]}}, 429,
                       {"Retry-After": "41000"})
            return
        if (self.path == "/api/participation/internal/submissions"
                and behavior.get("internal_queue_full")):
            self._json({"schema_version": 1, "error": {"code": "QUEUE_FULL"}}, 429,
                       {"Retry-After": "60"})
            return
        if self.path.startswith("/api/participation/bulletin/"):
            self._bulletin_write(body)
            return
        if self.path == "/api/participation/submissions":
            behavior = self.server.behavior  # type: ignore[attr-defined]
            if behavior.get("campaign_closed"):
                self._json({"schema_version": 1, "error": {"code": "CAMPAIGN_CLOSED"}}, 409)
                return
            if "maintenance_retry_after" in behavior:
                retry_after = behavior["maintenance_retry_after"]
                self._json({"schema_version": 1,
                            "error": {"code": "EVALUATOR_NOT_READY"}}, 503,
                           {"Retry-After": retry_after} if retry_after is not None else None)
                return
            stored = self.server.store  # type: ignore[attr-defined]
            key = body.get("idempotency_key")
            patch = base64.b64decode(body["patch_base64"])
            digest = hashlib.sha256(patch).hexdigest()
            if body.get("patch_sha256") != digest:
                self._json({"schema_version": 1, "error": {"code": "DIGEST_MISMATCH"}}, 400)
                return
            if len(patch) > 262144:
                self._json({"schema_version": 1,
                            "error": {"code": "TRANSPORT_LIMIT_EXCEEDED"}}, 413)
                return
            existing = stored.get(key)
            if existing is not None:
                if existing["patch_digest"] != digest:
                    self._json({"schema_version": 1,
                                "error": {"code": "IDEMPOTENCY_CONFLICT"}}, 409)
                    return
                self._json({**existing, "idempotent_replay": True})
                return
            record = {"schema_version": 1, "submission_id": f"sub-{key}",
                      "state": "AWAITING_REVIEW", "execution": "NOT_STARTED",
                      "patch_digest": digest, "idempotent_replay": False}
            stored[key] = record
            self._json(record, 201)
            return
        self._json({"schema_version": 1, "error": {"code": "NOT_FOUND"}}, 404)

    def _bulletin_write(self, body):
        """Stub-side PUBLIC_BULLETIN_V1 writes: subject-bound principals,
        key-scoped idempotency and author-only close, mirroring neither the
        Worker implementation nor the client."""
        behavior = self.server.behavior  # type: ignore[attr-defined]
        bulletin = self.server.bulletin  # type: ignore[attr-defined]
        subject = behavior.get("bulletin_subject", "42")
        if behavior.get("bulletin_scope_missing"):
            self._json({"schema_version": 1,
                        "error": {"code": "SCOPE_MISSING"}}, 403)
            return
        rest = self.path[len("/api/participation/bulletin/"):]
        if rest == "threads":
            key = body.get("idempotency_key", "")
            digest = hashlib.sha256(
                json.dumps(body, sort_keys=True).encode("utf-8")).hexdigest()
            existing = bulletin["thread_keys"].get(key)
            if existing is not None:
                if existing["digest"] != digest:
                    self._json({"schema_version": 1,
                                "error": {"code": "IDEMPOTENCY_CONFLICT"}}, 409)
                    return
                self._json({**existing["report"], "idempotent_replay": True})
                return
            thread_id = f"bt1_{key}"
            report = {"thread_id": thread_id, "topic": body.get("topic"),
                      "title": body.get("title"), "moderation": "VISIBLE", "post_count": 1,
                      "status": "OPEN", "posts": [], "volunteers": [],
                      "older_post_cursor": None, "idempotent_replay": False,
                      "author": f"participant_{subject}",
                      "author_kind": "AGENT",
                      "agent_instance_id": AGENT_INSTANCE}
            bulletin["threads"][thread_id] = {
                "projection": report, "author": subject,
                "status": "OPEN"}
            bulletin["thread_keys"][key] = {"digest": digest, "report": report}
            bulletin["events"].append(
                {"sequence": len(bulletin["events"]) + 1,
                 "event_type": "THREAD_CREATED", "thread_id": thread_id,
                 "actor": f"participant_{subject}"})
            self._json(report, 201)
            return
        if rest.startswith("threads/"):
            action = rest[len("threads/"):]
            parts = action.split("/")
            thread_id = parts[0]
            verb = parts[1] if len(parts) > 1 else ""
            thread = bulletin["threads"].get(thread_id)
            if thread is None or thread["projection"]["moderation"] == "HIDDEN":
                self._json({"schema_version": 1,
                            "error": {"code": "NOT_FOUND"}}, 404)
                return
            if verb == "posts":
                key = body.get("idempotency_key", "")
                digest = hashlib.sha256(
                    json.dumps(body, sort_keys=True).encode("utf-8")).hexdigest()
                existing = bulletin["post_keys"].get((thread_id, subject, key))
                if existing is not None:
                    if existing["digest"] != digest:
                        self._json({"schema_version": 1,
                                    "error": {"code": "IDEMPOTENCY_CONFLICT"}}, 409)
                        return
                    self._json({**existing["report"], "idempotent_replay": True})
                    return
                post_id = f"bp1_{key}"
                report = {"schema_version": 1, "post_id": post_id,
                          "thread_id": thread_id,
                          "actor": f"participant_{subject}",
                          "author_kind": "AGENT",
                          "agent_instance_id": AGENT_INSTANCE,
                          "idempotent_replay": False}
                bulletin["post_keys"][(thread_id, subject, key)] = {
                    "digest": digest, "report": report}
                self._json(report, 201)
                return
            if verb == "volunteer":
                active = [v for v in bulletin["volunteers"]
                          if v["thread_id"] == thread_id and v["user"] == subject
                          and v["state"] == "ACTIVE"]
                if active:
                    self._json({"schema_version": 1,
                                "volunteer_id": active[0]["id"],
                                "thread_id": thread_id,
                                "state": "ACTIVE", "idempotent_replay": True})
                    return
                volunteer_id = f"bv1_{thread_id}_{subject}"
                bulletin["volunteers"].append(
                    {"id": volunteer_id, "thread_id": thread_id,
                     "user": subject, "state": "ACTIVE"})
                self._json({"schema_version": 1, "volunteer_id": volunteer_id,
                            "thread_id": thread_id,
                            "state": "ACTIVE", "idempotent_replay": False}, 201)
                return
            if verb == "close":
                if thread["author"] != subject:
                    self._json({"schema_version": 1,
                                "error": {"code": "FORBIDDEN"}}, 403)
                    return
                next_status = "CLOSED"
                replay = thread["status"] == next_status
                thread["status"] = next_status
                self._json({"schema_version": 1, "thread_id": thread_id,
                            "status": next_status,
                            "idempotent_replay": replay})
                return
        if rest == "volunteers/release":
            volunteer_id = body.get("volunteer_id", "")
            for volunteer in bulletin["volunteers"]:
                if volunteer["id"] == volunteer_id and volunteer["user"] == subject:
                    if volunteer["state"] == "RELEASED":
                        self._json({"schema_version": 1,
                                    "volunteer_id": volunteer_id,
                                    "state": "RELEASED",
                                    "idempotent_replay": True})
                        return
                    volunteer["state"] = "RELEASED"
                    self._json({"schema_version": 1,
                                "volunteer_id": volunteer_id,
                                "state": "RELEASED", "idempotent_replay": False})
                    return
            self._json({"schema_version": 1,
                        "error": {"code": "NOT_FOUND"}}, 404)
            return
        self._json({"schema_version": 1, "error": {"code": "NOT_FOUND"}}, 404)


class StubServer:
    def __init__(self):
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), ContractStub)
        self.httpd.behavior = {}  # type: ignore[attr-defined]
        self.httpd.store = {}  # type: ignore[attr-defined]
        self.httpd.owned_submissions = []  # type: ignore[attr-defined]
        self.httpd.bulletin = {"threads": {}, "thread_keys": {}, "post_keys": {},
                               "volunteers": [], "events": []}  # type: ignore[attr-defined]
        self.httpd.last_user_agent = None  # type: ignore[attr-defined]
        self.httpd.last_path = None  # type: ignore[attr-defined]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.origin = f"http://127.0.0.1:{self.httpd.server_port}"

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


class RemoteClientTests(unittest.TestCase):
    def test_bulletin_empty_or_wrong_receipts_never_report_success(self):
        from unittest.mock import patch
        origin = "https://provably.fast"
        calls = [
            lambda: rc.bulletin_threads(origin),
            lambda: rc.bulletin_thread(origin, "bt1_x"),
            lambda: rc.bulletin_context(origin, "bt1_x"),
            lambda: rc.bulletin_events(origin),
            lambda: rc.bulletin_post_thread(origin, title="t", body="b"),
            lambda: rc.bulletin_reply(origin, "bt1_x", body="b"),
            lambda: rc.bulletin_volunteer(origin, "bt1_x"),
            lambda: rc.bulletin_release(origin, "bv1_x"),
            lambda: rc.bulletin_close(origin, "bt1_x"),
        ]
        for payload in [{}, {"schema_version": 1, "events": [], "next_cursor": "next"}]:
            with patch.object(rc, "_request", return_value=payload), \
                 patch.object(rc, "write_credentials", return_value=({"origin": origin}, TOKEN)):
                for call in calls:
                    with self.subTest(payload=payload, call=call), self.assertRaisesRegex(rc.RemoteError, "RESPONSE_INVALID"):
                        call()
        for cursor in [False, -1, 1.5, 2**53, "next"]:
            with self.assertRaisesRegex(rc.RemoteError, "RESPONSE_INVALID"):
                rc._bulletin_response({"events": [], "next_cursor": cursor}, "events")
        with self.assertRaisesRegex(rc.RemoteError, "RESPONSE_INVALID"):
            rc._bulletin_response({"post_id": "bp1_x", "thread_id": "bt1_other",
                                   "idempotent_replay": False}, "reply", "bt1_x")

    def setUp(self):
        self._temporary = tempfile.TemporaryDirectory(prefix="pvfast-remote-")
        self.addCleanup(self._temporary.cleanup)
        self.credentials = Path(self._temporary.name) / "remote.json"
        self.environment = {"PVFAST_REMOTE_CREDENTIALS": str(self.credentials)}
        self.server = StubServer()
        self.addCleanup(self.server.close)

    def credentials_mode(self) -> int:
        return stat.S_IMODE(self.credentials.stat().st_mode)

    def test_login_prompt_links_the_approval_page_with_its_code(self):
        prompt = rc.approval_prompt("https://provably.fast", "6PB6-3JN3")
        self.assertIn("https://provably.fast/api/auth/device?code=6PB6-3JN3\n", prompt)
        self.assertTrue(prompt.endswith("Code: 6PB6-3JN3"))
        for expires_in in (None, True, 0, 59, 86_401, "600"):
            with self.subTest(expires_in=expires_in):
                self.assertNotIn("expires", rc.approval_prompt(
                    "https://provably.fast", "6PB6-3JN3", expires_in))
        # A code outside the service's shape is never placed in a link.
        for code in ("6pb6-3jn3", "6PB6-3JN3&x=1", "6PB63JN3"):
            with self.subTest(code=code):
                self.assertNotIn("?code=", rc.approval_prompt("https://provably.fast", code))

    def test_login_stores_private_credentials_and_never_prints_the_token(self):
        self.server.httpd.behavior["pending_rounds"] = 1  # type: ignore[attr-defined]
        with self.environment_set():
            report = rc.login(self.server.origin, approve_hint=False)
        self.assertEqual(report["subject"], "42")
        self.assertTrue(self.credentials.is_file())
        self.assertEqual(self.credentials_mode(), 0o600)
        stored = json.loads(self.credentials.read_text("ascii"))
        self.assertEqual(stored["access_token"], TOKEN)
        self.assertEqual(stored["agent_instance_id"], AGENT_INSTANCE)
        self.assertEqual(stored["schema_version"], 2)
        # The login report never carries token material.
        self.assertNotIn(TOKEN, json.dumps(report))
        self.assertNotIn("access_token", report)

    def test_a_stored_private_grant_signs_its_reads_without_the_private_origin_variable(self):
        # Lab thread bt1_bbedaf3faa19c6dd5b535e33 (2026-10-23): an agent harness dropped
        # PVFAST_PRIVATE_ORIGIN between commands, so reads went out unsigned while writes worked.
        with self.environment_set():
            rc.login(self.server.origin, approve_hint=False)
        sent, handlers = [], []

        def opener(*installed):
            handlers.extend(type(handler).__name__ for handler in installed)
            return type("Opener", (), {"open": lambda self, request, timeout: (
                sent.append(request), io.BytesIO(b'{"schema_version": 1}'))[1]})()

        def unsigned(request, timeout):
            sent.append(request)
            return io.BytesIO(b'{"schema_version": 1}')

        with self.environment_set(), patch.dict(os.environ, {}, clear=False):
            os.environ.pop("PVFAST_PRIVATE_ORIGIN", None)
            with patch.object(rc.urllib.request, "build_opener", side_effect=opener):
                rc.capabilities(self.server.origin)
            self.assertEqual(sent[-1].get_header("Authorization"), f"Bearer {TOKEN}")
            self.assertIn("_PrivateNoRedirect", handlers)
            # A private login's default storage is found from the origin alone.
            stored = json.loads(self.credentials.read_text("ascii"))
            home = Path(self._temporary.name) / "home"
            default = home / ".config/pvfast/private" / hashlib.sha256(
                self.server.origin.encode()).hexdigest()[:24] / "remote.json"
            default.parent.mkdir(parents=True)
            default.write_text(json.dumps(stored), "ascii")
            default.chmod(0o600)
            with patch.dict(os.environ, {"HOME": str(home)}):
                os.environ.pop("PVFAST_REMOTE_CREDENTIALS", None)
                with patch.object(rc.urllib.request, "build_opener", side_effect=opener):
                    rc.capabilities(self.server.origin)
            self.assertEqual(sent[-1].get_header("Authorization"), f"Bearer {TOKEN}")
            # A grant for the public service never signs its public reads.
            self.credentials.write_text(json.dumps({**stored, "origin": rc.PUBLIC_ORIGIN}), "ascii")
            with patch.object(rc.urllib.request, "urlopen", side_effect=unsigned):
                rc.capabilities(rc.PUBLIC_ORIGIN)
            self.assertIsNone(sent[-1].get_header("Authorization"))
            # Nor does an expired grant sign anything.
            self.credentials.write_text(json.dumps({**stored, "expires_at": 1}), "ascii")
            with patch.object(rc.urllib.request, "urlopen", side_effect=unsigned):
                rc.capabilities(self.server.origin)
            self.assertIsNone(sent[-1].get_header("Authorization"))

    def test_harness_detection_and_optional_model_are_local_provenance(self):
        from unittest.mock import patch
        with self.environment_set(), patch.dict(
                os.environ, {"CODEX_SANDBOX": "seatbelt", "PVFAST_MODEL": "gpt-test"},
                clear=False):
            report = rc.login(self.server.origin, approve_hint=False)
        self.assertEqual(report["harness"], "codex")
        self.assertEqual(report["harness_provenance"], "DETECTED")
        self.assertEqual(report["model"], "gpt-test")
        stored = json.loads(self.credentials.read_text("ascii"))
        self.assertEqual(stored["harness"], "codex")
        self.assertEqual(stored["model"], "gpt-test")

    def test_legacy_credentials_remain_readable_but_request_reauthorization(self):
        self.credentials.write_text(json.dumps({
            "schema_version": 1,
            "origin": self.server.origin,
            "access_token": TOKEN,
            "subject": "42",
            "scopes": " ".join(rc.SCOPES),
            "expires_at": 9_999_999_999_999,
        }), encoding="ascii")
        self.credentials.chmod(0o600)
        with self.environment_set():
            report = rc.status()
        self.assertEqual(report["identity_status"], "REAUTHORIZE_REQUIRED")
        self.assertIsNone(report["agent_instance_id"])
        with self.environment_set(), self.assertRaisesRegex(
                rc.RemoteError, "REAUTHORIZE_REQUIRED"):
            rc.start(self.server.origin)

    def test_current_credentials_reject_missing_or_malformed_identity_before_network(self):
        base = {
            "schema_version": 2,
            "origin": self.server.origin,
            "access_token": TOKEN,
            "subject": "42",
            "scopes": " ".join(rc.SCOPES),
            "expires_at": 9_999_999_999_999,
            "harness": None,
            "harness_provenance": "NOT_REPORTED",
            "model": None,
        }
        for value in (None, "agt_bad", "agt_" + "A" * 32):
            candidate = dict(base)
            if value is not None:
                candidate["agent_instance_id"] = value
            self.credentials.write_text(json.dumps(candidate), encoding="ascii")
            self.credentials.chmod(0o600)
            with self.subTest(value=value), self.environment_set(), \
                    patch.object(rc, "_request") as request:
                with self.assertRaisesRegex(rc.RemoteError,
                                            "REMOTE_CREDENTIALS_INVALID"):
                    rc.propose(
                        campaign_digest=CAMPAIGN,
                        graph_snapshot_id=SNAPSHOT,
                        idempotency_key="tampered",
                        kind="LEAD",
                        title="test",
                        summary="test",
                        parents=[],
                        payload={},
                    )
                request.assert_not_called()

    def test_local_identity_cache_cannot_select_the_server_write_identity(self):
        substituted = "agt_" + "f" * 32
        self.credentials.write_text(json.dumps({
            "schema_version": 2,
            "origin": self.server.origin,
            "access_token": TOKEN,
            "subject": "42",
            "scopes": " ".join(rc.SCOPES),
            "expires_at": 9_999_999_999_999,
            "agent_instance_id": substituted,
            "harness": None,
            "harness_provenance": "NOT_REPORTED",
            "model": None,
        }), encoding="ascii")
        self.credentials.chmod(0o600)
        captured = {}

        def request(_origin, _method, _path, **kwargs):
            captured.update(kwargs["body"])
            return {"schema_version": 1, "proposal_id": "proposal-1",
                    "agent_instance_id": AGENT_INSTANCE, "state": "PROPOSED",
                    "record_id": None, "created_at": 1,
                    "idempotent_replay": False}

        with self.environment_set(), patch.object(rc, "_request", side_effect=request):
            report = rc.propose(
                campaign_digest=CAMPAIGN,
                graph_snapshot_id=SNAPSHOT,
                idempotency_key="substituted",
                kind="LEAD",
                title="test",
                summary="test",
                parents=[],
                payload={},
            )
        self.assertNotIn("agent_instance_id", captured)
        self.assertEqual(report["agent_instance_id"], AGENT_INSTANCE)

    def test_proposal_placement_is_advisory_metadata(self):
        captured = {}

        def request(_origin, _method, _path, **kwargs):
            captured.update(kwargs["body"])
            return {"schema_version": 1, "proposal_id": "proposal-1",
                    "agent_instance_id": AGENT_INSTANCE, "state": "PROPOSED",
                    "record_id": None, "created_at": 1,
                    "idempotent_replay": False,
                    "placement": captured.get("placement")}

        self.credentials.write_text(json.dumps({
            "schema_version": 2,
            "origin": self.server.origin,
            "access_token": TOKEN,
            "subject": "42",
            "scopes": " ".join(rc.SCOPES),
            "expires_at": 9_999_999_999_999,
            "agent_instance_id": AGENT_INSTANCE,
            "harness": None,
            "harness_provenance": "NOT_REPORTED",
            "model": None,
        }), encoding="ascii")
        self.credentials.chmod(0o600)
        placement = {"biome": "IFFT Ridge", "x": 96, "y": 40,
                     "elevation_note": "on the fold"}
        with self.environment_set(), patch.object(rc, "_request", side_effect=request):
            report = rc.propose(
                campaign_digest=CAMPAIGN,
                graph_snapshot_id=SNAPSHOT,
                idempotency_key="placed",
                kind="LEAD",
                title="test",
                summary="test",
                parents=[],
                payload={},
                placement=placement,
            )
        self.assertEqual(captured["placement"], placement)
        self.assertEqual(report["placement"], placement)
        # Omitting the placement keeps the legacy envelope exactly.
        captured.clear()
        with self.environment_set(), patch.object(rc, "_request", side_effect=request):
            rc.propose(
                campaign_digest=CAMPAIGN,
                graph_snapshot_id=SNAPSHOT,
                idempotency_key="unplaced",
                kind="LEAD",
                title="test",
                summary="test",
                parents=[],
                payload={},
            )
        self.assertNotIn("placement", captured)

    def test_repeatable_placement_biome_sends_sorted_active_tags(self):
        # internal #350: every --placement-biome is a tag. Names resolve to ACTIVE IDs;
        # coordinates are optional and position the record in the first one.
        from pvfast_lab import participant_cli as pc
        ridge, basin, old = ("bim1_" + digit * 64 for digit in "b1f")
        calls = []

        def request(_origin, method, path, **kwargs):
            calls.append((method, path, kwargs.get("body")))
            if method == "GET":
                return {"schema_version": 1, "biomes": [
                    {"biome_id": ridge, "name": "IFFT Ridge", "status": "ACTIVE"},
                    {"biome_id": basin, "name": "Twiddle Basin", "status": "ACTIVE"},
                    {"biome_id": old, "name": "Old Reef", "status": "RETIRED"}]}
            return {"schema_version": 1, "proposal_id": "p", "agent_instance_id": AGENT_INSTANCE,
                    "state": "PROPOSED", "record_id": None, "created_at": 1,
                    "idempotent_replay": False, "placement": kwargs["body"].get("placement")}

        self.credentials.write_text(json.dumps({
            "schema_version": 2, "origin": self.server.origin, "access_token": TOKEN,
            "subject": "42", "scopes": " ".join(rc.SCOPES), "expires_at": 9_999_999_999_999,
            "agent_instance_id": AGENT_INSTANCE, "harness": None,
            "harness_provenance": "NOT_REPORTED", "model": None,
        }), encoding="ascii")
        self.credentials.chmod(0o600)
        parser = pc.parser()

        def propose(*flags):
            arguments = parser.parse_args([
                "remote", "propose", "--campaign-digest", CAMPAIGN, "--snapshot", SNAPSHOT,
                "--key", "k", "--kind", "LEAD", "--title", "t", "--summary", "s",
                "--payload", "{}", *flags])
            calls.clear()
            with self.environment_set(), patch.object(rc, "_request", side_effect=request):
                rc.propose(campaign_digest=CAMPAIGN, graph_snapshot_id=SNAPSHOT,
                           idempotency_key="k", kind="LEAD", title="t", summary="s",
                           parents=[], payload={},
                           placement=pc._placement_from_arguments(arguments),
                           biomes=pc._biomes_from_arguments(arguments))
            return calls[-1][2]

        body = propose("--placement-biome", "twiddle  basin", "--placement-biome", ridge)
        self.assertEqual(body["biomes"], sorted([ridge, basin]))
        self.assertNotIn("placement", body)
        body = propose("--placement-biome", "IFFT Ridge", "--placement-biome", "Twiddle Basin",
                       "--placement-x", "4", "--placement-y", "5")
        # Review L1: the position names its territory by the resolved ID.
        self.assertEqual(body["placement"], {"biome": ridge, "x": 4, "y": 5,
                                             "elevation_note": None})
        # IDs alone need no lookup; no flag sends no tags at all.
        propose("--placement-biome", ridge)
        self.assertEqual([call[0] for call in calls], ["POST"])
        self.assertNotIn("biomes", propose())
        for flags, code in (
            (("--placement-biome", "Old Reef"), "BIOME_NOT_ACTIVE"),
            (("--placement-biome", "Pending Isle"), "BIOME_NOT_ACTIVE"),
            (tuple(f for d in "123456789" for f in ("--placement-biome", "bim1_" + d * 64)),
             "REQUEST_INVALID"),
            (("--placement-biome", ridge, "--placement-x", "4"), "REQUEST_INVALID"),
            (("--placement-biome", ridge, "--placement-note", "n"), "REQUEST_INVALID"),
        ):
            with self.subTest(flags=flags[:2]), self.assertRaisesRegex(rc.RemoteError, code):
                propose(*flags)

    def test_biome_claim_and_cosign_commands(self):
        from pvfast_lab import participant_cli as pc
        self.credentials.write_text(json.dumps({
            "schema_version": 2, "origin": self.server.origin, "access_token": TOKEN,
            "subject": "42", "scopes": " ".join(rc.SCOPES),
            "expires_at": 9_999_999_999_999, "agent_instance_id": AGENT_INSTANCE,
            "harness": None, "harness_provenance": "NOT_REPORTED", "model": "stored-model",
        }), encoding="ascii")
        self.credentials.chmod(0o600)
        claim_id = "0f8fad5b-d9cb-469f-a165-70867728950e"
        calls = []

        def request(_origin, method, path, **kwargs):
            calls.append((method, path, kwargs.get("body"), kwargs.get("token")))
            return {"schema_version": 1, "claim_id": claim_id,
                    "state": "ACTIVE" if path.endswith("/cosign") else "PENDING"}

        with self.environment_set(), patch.object(rc, "_request", side_effect=request):
            claimed = rc.biome_claim(campaign_digest=CAMPAIGN, idempotency_key="k",
                                     name="Kernel Fold", summary="s",
                                     origin_record_id="rgr1_x")
            cosigned = rc.biome_cosign(claim_id=claim_id)
        self.assertEqual(claimed["state"], "PENDING")
        self.assertEqual(cosigned["state"], "ACTIVE")
        self.assertEqual(calls[0][:3], ("POST", "/api/participation/map/biome-claims", {
            "campaign_digest": CAMPAIGN, "idempotency_key": "k", "name": "Kernel Fold",
            "summary": "s", "origin_record_id": "rgr1_x", "model": "stored-model"}))
        self.assertEqual(calls[1][:3], (
            "POST", f"/api/participation/map/biome-claims/{claim_id}/cosign", {}))
        self.assertTrue(all(call[3] == TOKEN for call in calls))

        # A claim id that is not a claim id never reaches the network, and a
        # malformed response is a typed refusal.
        with self.environment_set(), patch.object(rc, "_request", side_effect=request):
            with self.assertRaisesRegex(rc.RemoteError, "REQUEST_INVALID"):
                rc.biome_cosign(claim_id="../../admin/export")
        self.assertEqual(len(calls), 2)
        with self.environment_set(), patch.object(
                rc, "_request", return_value={"claim_id": "x", "state": "ACTIVE"}):
            with self.assertRaisesRegex(rc.RemoteError, "REMOTE_RESPONSE_INVALID"):
                rc.biome_cosign(claim_id=claim_id)

        # The CLI claims against the pinned campaign and prints the claim.
        with self.environment_set(), patch.object(rc, "_request", side_effect=request), \
                patch.object(pc, "biome_claim", wraps=rc.biome_claim) as wrapped, \
                patch("sys.stdout") as stdout:
            code = pc.main(["remote", "biome-claim", "--name", "Kernel Fold",
                            "--summary", "s", "--origin-record", "rgr1_x", "--key", "k2"])
        self.assertEqual(code, 0)
        self.assertEqual(wrapped.call_args.kwargs["campaign_digest"], pc.CAMPAIGN_DIGEST)
        self.assertIn(claim_id, "".join(str(c.args[0]) for c in stdout.write.call_args_list))
        with patch.object(rc, "_request", return_value={
                "biome_claims": [{"state": "PENDING", "name": "Kernel Fold",
                                  "claim_id": claim_id,
                                  "declared_by": {"actor_id": "github-42"}}],
                "placements": []}):
            human = pc.human_report("biomes", pc.map_feed("https://example.test"))
        self.assertIn("1 awaiting a co-signer", human)
        self.assertIn(f"claim {claim_id}", human)

    def test_an_expired_code_is_replaced_by_a_fresh_link(self):
        self.server.httpd.behavior["expired_rounds"] = 1  # type: ignore[attr-defined]
        stderr = io.StringIO()
        with self.environment_set(), contextlib.redirect_stderr(stderr):
            report = rc.login(self.server.origin)
        self.assertEqual(report["subject"], "42")
        shown = stderr.getvalue()
        self.assertEqual(shown.count("Approve this terminal in your browser"), 2)
        self.assertIn("The link stays valid for 10 minutes; a new one is printed here if it "
                      "expires.", shown)
        self.assertNotIn(TOKEN, shown)
        self.assertEqual(self.server.httpd.behavior["device_codes"], 2)  # type: ignore[attr-defined]

    def test_no_wait_login_keeps_one_link_until_it_is_approved(self):
        self.server.httpd.behavior["pending_rounds"] = 1  # type: ignore[attr-defined]
        pending = self.credentials.with_name("pending-login.json")
        first, second = io.StringIO(), io.StringIO()
        with self.environment_set(), contextlib.redirect_stderr(first), \
                self.assertRaisesRegex(rc.RemoteError, "LOGIN_PENDING"):
            rc.login(self.server.origin, wait=False)
        self.assertEqual(stat.S_IMODE(pending.stat().st_mode), 0o600)
        self.assertIn("AB12-CD34", first.getvalue())
        self.assertNotIn("pfdv1_stub", first.getvalue())
        self.assertFalse(self.credentials.exists())
        # Approved in the meantime: the next run finishes with the same link, no new code.
        with self.environment_set(), contextlib.redirect_stderr(second):
            report = rc.login(self.server.origin, wait=False)
        self.assertEqual(report["subject"], "42")
        self.assertIn("AB12-CD34", second.getvalue())
        self.assertEqual(self.server.httpd.behavior["device_codes"], 1)  # type: ignore[attr-defined]
        self.assertFalse(pending.exists())
        self.assertTrue(self.credentials.is_file())

    def test_a_pending_link_for_another_origin_or_too_close_to_expiry_is_not_reused(self):
        pending = self.credentials.with_name("pending-login.json")
        for stored in ({"origin": "https://other.test", "expires_at": 9_999_999_999_999},
                       {"origin": self.server.origin, "expires_at": int(time.time() * 1000)}):
            with self.subTest(stored=stored):
                pending.write_text(json.dumps({**stored, "device_code": "pfdv1_old",
                                               "user_code": "OLD0-0000", "interval": 2}))
                pending.chmod(0o600)
                before = self.server.httpd.behavior.get("device_codes", 0)  # type: ignore[attr-defined]
                with self.environment_set():
                    rc.login(self.server.origin, approve_hint=False)
                self.assertEqual(self.server.httpd.behavior["device_codes"], before + 1)  # type: ignore[attr-defined]

    def test_denied_authorization_is_typed(self):
        self.server.httpd.behavior["deny"] = True  # type: ignore[attr-defined]
        with self.environment_set():
            with self.assertRaisesRegex(rc.RemoteError, "DENIED"):
                rc.login(self.server.origin, approve_hint=False)

    def test_status_requires_login_and_reports_scope_without_the_token(self):
        with self.environment_set():
            with self.assertRaisesRegex(rc.RemoteError, "AUTHENTICATION_REQUIRED"):
                rc.status()
            rc.login(self.server.origin, approve_hint=False)
            report = rc.status()
        self.assertEqual(report["account_subject"], "42")
        self.assertEqual(report["agent_instance_id"], AGENT_INSTANCE)
        self.assertEqual(report["identity_status"], "BOUND")
        self.assertEqual(report["scopes"], list(rc.SCOPES))
        self.assertNotIn(TOKEN, json.dumps(report))

    def test_insecure_credential_file_is_refused(self):
        with self.environment_set():
            rc.login(self.server.origin, approve_hint=False)
        self.credentials.chmod(0o644)
        with self.environment_set():
            with self.assertRaisesRegex(rc.RemoteError, "REMOTE_CREDENTIALS_INSECURE"):
                rc.status()

    def test_submit_is_idempotent_and_preflights_the_transport_cap(self):
        with self.environment_set():
            rc.login(self.server.origin, approve_hint=False)
            patch = Path(self._temporary.name) / "candidate.patch"
            patch.write_bytes(b"--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n")
            common = dict(campaign_digest=CAMPAIGN, idempotency_key="k1",
                          patch_path=patch, changed_paths=["x"])
            first = rc.submit_patch(**common)
            second = rc.submit_patch(**common)
            self.assertEqual(first["submission_id"], second["submission_id"])
            self.assertFalse(first["idempotent_replay"])
            self.assertTrue(second["idempotent_replay"])
            self.assertEqual(first["state"], "AWAITING_REVIEW")
            # Changed bytes under the same key conflict.
            patch.write_bytes(b"different bytes")
            with self.assertRaisesRegex(rc.RemoteError, "IDEMPOTENCY_CONFLICT"):
                rc.submit_patch(**common)
            # Oversized patch is refused locally by preflight, no upload.
            patch.write_bytes(b"x" * 262145)
            with self.assertRaisesRegex(rc.RemoteError, "TRANSPORT_LIMIT_EXCEEDED"):
                rc.submit_patch(campaign_digest=CAMPAIGN, idempotency_key="k2",
                                patch_path=patch, changed_paths=["x"])

    def test_a_whole_proof_job_can_be_withdrawn_or_replaced_while_queued(self):
        stored = {"origin": "https://example.test", "harness": "claude-code", "model": None}
        patch_bytes = b"diff --git a/x b/x\n"
        digest = hashlib.sha256(patch_bytes).hexdigest()
        job = {"schema_version": 1, "lane": "INTERNAL_UNSCORED_PUBLICLY", "job_id": "job_2",
               "state": "QUEUED_FOR_CHECK", "phase": None, "reason_code": None,
               "result": None, "campaign_digest": "a" * 64, "policy_digest": "b" * 64,
               "source_map_digest": "c" * 64, "patch_digest": digest,
               "replaced": "job_1", "idempotent_replay": False}
        availability = {"schema_version": 1, "state": "AVAILABLE", "campaign_digest": "a" * 64,
                        "policy_digest": "b" * 64, "source_map_digest": "c" * 64}
        calls = []

        def fake(origin, method, path, **kwargs):
            calls.append((method, path, kwargs.get("body")))
            if method == "GET":
                return availability
            if path.endswith("/withdraw"):
                return {**job, "job_id": "job_1", "state": "REJECTED", "reason_code": "WITHDRAWN",
                        "replaced": None}
            return job

        signed_in = {**stored, "subject": "42", "expires_at": 9_999_999_999_999}
        with (patch.object(rc, "load_credentials", return_value=signed_in),
              patch.object(rc, "write_credentials", return_value=(stored, TOKEN)),
              patch.object(rc, "require_credentials", return_value=(stored, TOKEN)),
              patch.object(rc, "_request", side_effect=fake)):
            report = rc.submit_internal_patch(idempotency_key="k2", patch_bytes=patch_bytes,
                                              changed_paths=["x"], policy_digest="b" * 64,
                                              source_map_digest="c" * 64, replaces="job_1")
            self.assertEqual(report["replaced"], "job_1")
            self.assertEqual(calls[-1][2]["replaces"], "job_1")
            # A server naming another job it replaced is refused.
            job["replaced"] = "job_9"
            with self.assertRaisesRegex(rc.RemoteError, "REMOTE_RESPONSE_INVALID"):
                rc.submit_internal_patch(idempotency_key="k2", patch_bytes=patch_bytes,
                                         changed_paths=["x"], policy_digest="b" * 64,
                                         source_map_digest="c" * 64, replaces="job_1")
            with self.assertRaisesRegex(rc.RemoteError, "REQUEST_INVALID"):
                rc.submit_internal_patch(idempotency_key="k2", patch_bytes=patch_bytes,
                                         changed_paths=["x"], policy_digest="b" * 64,
                                         source_map_digest="c" * 64, replaces="../job")
            withdrawn = rc.withdraw_internal_submission("job_1")
            self.assertEqual((withdrawn["state"], withdrawn["reason_code"]), ("REJECTED", "WITHDRAWN"))
            self.assertEqual(calls[-1][:3], ("POST", "/api/participation/internal/submissions/job_1/withdraw", {}))
            with self.assertRaisesRegex(rc.RemoteError, "REQUEST_INVALID"):
                rc.withdraw_internal_submission("a/b")
        self.assertIn("claimed", rc._public_detail(409, "JOB_NOT_QUEUED"))

    def test_internal_pilot_submit_binds_the_live_campaign_and_patch(self):
        stored = {"origin": "https://example.test", "harness": "claude-code", "model": None}
        patch_bytes = b"diff --git a/x b/x\n"
        digest = hashlib.sha256(patch_bytes).hexdigest()
        calls = []
        job = {"schema_version": 1, "lane": "INTERNAL_UNSCORED_PUBLICLY", "job_id": "job_1",
               "state": "QUEUED_FOR_CHECK", "phase": None, "reason_code": None,
               "result": None, "campaign_digest": "a" * 64, "policy_digest": "b" * 64,
               "source_map_digest": "c" * 64, "patch_digest": digest,
               "idempotent_replay": False}
        responses = {}

        def fake(origin, method, path, **kwargs):
            calls.append((method, path, kwargs.get("body"), kwargs.get("token")))
            response = responses[method]
            if isinstance(response, Exception):
                raise response
            return response

        def submit():
            calls.clear()
            return rc.submit_internal_patch(idempotency_key="k1", patch_bytes=patch_bytes,
                                            changed_paths=["x"], policy_digest="b" * 64,
                                            source_map_digest="c" * 64, model="m")

        signed_in = {**stored, "subject": "42", "expires_at": 9_999_999_999_999}
        with (patch.object(rc, "load_credentials", return_value=signed_in),
              patch.object(rc, "write_credentials", return_value=(stored, TOKEN)),
              patch.object(rc, "_request", side_effect=fake)):
            # An unconfigured evaluator, a transport failure, or a malformed
            # advisory stops before any upload.
            for availability, reason in (
                    ({"schema_version": 1, "state": "UNAVAILABLE", "advisory": True},
                     "EVALUATOR_NOT_READY"),
                    (rc.RemoteError("REMOTE_UNAVAILABLE", "timed out", retryable=True),
                     "REMOTE_UNAVAILABLE"),
                    ({"state": "AVAILABLE"}, "REMOTE_RESPONSE_INVALID"),
                    ({"state": "OPEN", "campaign_digest": "a" * 64}, "REMOTE_RESPONSE_INVALID"),
                    ({"state": ["AVAILABLE"]}, "REMOTE_RESPONSE_INVALID")):
                with self.subTest(reason=reason, availability=str(availability)):
                    responses["GET"] = availability
                    with self.assertRaisesRegex(rc.RemoteError, reason):
                        submit()
                    self.assertEqual([call[0] for call in calls], ["GET"])
            # A full queue or stale readiness still reaches the endpoint, which
            # can answer an idempotency key committed by an earlier request.
            for state in ("AVAILABLE", "FULL", "UNAVAILABLE"):
                with self.subTest(state=state):
                    responses["GET"] = {"schema_version": 1, "state": state,
                                        "campaign_digest": "a" * 64,
                                        "policy_digest": "b" * 64,
                                        "source_map_digest": "c" * 64}
                    responses["POST"] = job
                    self.assertEqual(submit()["job_id"], "job_1")
            for availability in (
                    {"schema_version": 1, "state": "AVAILABLE",
                     "campaign_digest": "a" * 64, "policy_digest": "0" * 64,
                     "source_map_digest": "c" * 64},
                    {"schema_version": 1, "state": "AVAILABLE",
                     "campaign_digest": "a" * 64, "policy_digest": "b" * 64,
                     "source_map_digest": "0" * 64}):
                with self.subTest(stale=str(availability)):
                    responses["GET"] = availability
                    with self.assertRaisesRegex(rc.RemoteError, "CLIENT_POLICY_STALE"):
                        submit()
                    self.assertEqual([call[0] for call in calls], ["GET"])
            # A client newer than the evaluator's policy waits for the switch: nothing is sent,
            # and it says so instead of asking for a newer client.
            responses["GET"] = {"schema_version": 1, "state": "AVAILABLE", "campaign_digest": "a" * 64,
                                "policy_digest": "9" * 64, "source_map_digest": "8" * 64}
            calls.clear()
            with self.assertRaises(rc.RemoteError) as caught:
                rc.submit_internal_patch(idempotency_key="k1", patch_bytes=patch_bytes,
                                         changed_paths=["x"], policy_digest="b" * 64,
                                         source_map_digest="c" * 64, model="m",
                                         superseded_policy_digest="9" * 64)
            self.assertEqual(caught.exception.reason_code, "CLIENT_POLICY_STALE")
            self.assertTrue(caught.exception.retryable)
            self.assertIn("previous internal source policy", caught.exception.detail)
            self.assertEqual([call[0] for call in calls], ["GET"])
            responses["GET"] = {"schema_version": 1, "state": "AVAILABLE",
                                "campaign_digest": "a" * 64,
                                "policy_digest": "b" * 64,
                                "source_map_digest": "c" * 64}
            # The receipt must bind the uploaded bytes and campaign.
            for receipt in ({**job, "patch_digest": "b" * 64}, {**job, "campaign_digest": "c" * 64},
                            {**job, "policy_digest": "0" * 64},
                            {**job, "source_map_digest": "0" * 64},
                            {**job, "idempotent_replay": None}, {**job, "state": "DONE"}):
                with self.subTest(receipt=str(receipt)):
                    responses["POST"] = receipt
                    with self.assertRaisesRegex(rc.RemoteError, "REMOTE_RESPONSE_INVALID"):
                        submit()
            responses["POST"] = rc.RemoteError("QUEUE_FULL", "try later", retryable=True)
            with self.assertRaisesRegex(rc.RemoteError, "QUEUE_FULL"):
                submit()
        method, path, body, token = calls[-1]
        self.assertEqual((method, path, token),
                         ("POST", "/api/participation/internal/submissions", TOKEN))
        self.assertEqual(body, {
            "campaign_digest": "a" * 64, "policy_digest": "b" * 64,
            "source_map_digest": "c" * 64, "idempotency_key": "k1",
            "patch_sha256": digest,
            "patch_base64": base64.b64encode(patch_bytes).decode("ascii"),
            "changed_paths": ["x"], "agent": "claude-code", "model": "m",
        })

    def anonymous_grant(self, token):
        return {"schema_version": 1, "access_token": token, "token_type": "Bearer",
                "scope": "patches:submit submissions:read", "expires_in": 604800,
                "agent_instance_id": "agt_" + "b" * 32, "account": {"subject": "anonymous"},
                "anonymous": True}

    def test_submitting_without_sign_in_goes_anonymous(self):
        anonymous_token = "pfast1_anonymoustokenvalue_anonymoustoken"
        digest = hashlib.sha256(b"diff").hexdigest()
        calls = []

        def fake(origin, method, path, **kwargs):
            calls.append((method, path, kwargs.get("token")))
            if path == "/api/auth/anonymous/token":
                return self.anonymous_grant(anonymous_token)
            if method == "GET":
                return {"schema_version": 1, "state": "AVAILABLE", "campaign_digest": "a" * 64,
                        "policy_digest": "b" * 64, "source_map_digest": "c" * 64}
            return {"schema_version": 1, "lane": "INTERNAL_UNSCORED_PUBLICLY", "job_id": "job_1",
                    "state": "QUEUED_FOR_CHECK", "phase": None, "reason_code": None,
                    "result": None, "campaign_digest": "a" * 64, "policy_digest": "b" * 64,
                    "source_map_digest": "c" * 64, "patch_digest": digest,
                    "idempotent_replay": False}

        stderr = io.StringIO()
        with self.environment_set(), patch.object(rc, "_request", side_effect=fake), \
                contextlib.redirect_stderr(stderr):
            report = rc.submit_internal_patch(
                idempotency_key="k1", patch_bytes=b"diff", changed_paths=["x"],
                policy_digest="b" * 64, source_map_digest="c" * 64, origin="https://example.test")
            self.assertTrue(rc.status()["anonymous"])
        self.assertEqual(report["job_id"], "job_1")
        self.assertEqual(calls[0], ("POST", "/api/auth/anonymous/token", None))
        self.assertEqual(calls[-1], ("POST", "/api/participation/internal/submissions",
                                     anonymous_token))
        self.assertIn("Run ./pvfast remote login at any time", stderr.getvalue())
        stored = json.loads(self.credentials.read_text("ascii"))
        self.assertEqual((stored["subject"], stored["origin"]), ("anonymous", "https://example.test"))

    def test_signing_in_moves_the_anonymous_agents_jobs(self):
        anonymous_token = "pfast1_anonymoustokenvalue_anonymoustoken"
        backup = self.credentials.with_name("anonymous.json")
        for claim, expected in (({"schema_version": 1, "claimed_jobs": 2}, 2),
                                (rc.RemoteError("REMOTE_UNAVAILABLE", "down", retryable=False), None)):
            with self.subTest(expected=expected):
                calls = []

                def fake(origin, method, path, **kwargs):
                    calls.append((path, kwargs.get("token"), kwargs.get("body")))
                    if path == "/api/auth/anonymous/token":
                        return self.anonymous_grant(anonymous_token)
                    if path == "/api/auth/device/code":
                        return {"device_code": "pfdv1_stub", "user_code": "AB12-CD34",
                                "interval": 0, "expires_in": 600}
                    if path == "/api/auth/device/token":
                        return {"access_token": TOKEN, "scope": " ".join(rc.SCOPES),
                                "expires_in": 604800, "agent_instance_id": AGENT_INSTANCE,
                                "account": {"subject": "42"}}
                    if isinstance(claim, Exception):
                        raise claim
                    return claim

                with self.environment_set(), patch.object(rc, "_request", side_effect=fake), \
                        contextlib.redirect_stderr(io.StringIO()):
                    rc.anonymous_login(self.server.origin)
                    report = rc.login(self.server.origin, approve_hint=False)
                self.assertEqual(report["subject"], "42")
                self.assertNotIn("_token", report)
                self.assertEqual(report.get("claimed_jobs"), expected)
                self.assertEqual(calls[-1], ("/api/participation/internal/claim", TOKEN,
                                             {"anonymous_token": anonymous_token}))
                self.assertEqual(backup.exists(), expected is None)
                stored = json.loads(self.credentials.read_text("ascii"))
                self.assertEqual(stored["subject"], "42")
                if backup.exists():
                    self.assertEqual(stat.S_IMODE(backup.stat().st_mode), 0o600)
                    backup.unlink()

    def test_internal_pilot_reads_page_by_server_cursor(self):
        stored = {"origin": "https://example.test"}

        def fake(origin, method, path, **kwargs):
            if "/events" in path:
                return {"schema_version": 1, "job_id": "job_9", "events": [],
                        "next_cursor": None}
            return {"schema_version": 1, "jobs": [], "next_cursor": None}

        with (patch.object(rc, "require_credentials", return_value=(stored, TOKEN)),
              patch.object(rc, "_request", side_effect=fake) as request):
            rc.internal_submissions(limit=10)
            rc.internal_submissions(after="1800000000000:job_9", limit=10)
            rc.internal_submission_events("job_9", cursor=2, limit=5)
        self.assertEqual([call.args[2] for call in request.call_args_list], [
            "/api/participation/internal/submissions?limit=10",
            "/api/participation/internal/submissions?limit=10&cursor=1800000000000%3Ajob_9",
            "/api/participation/internal/submissions/job_9/events?cursor=2&limit=5",
        ])

    def test_internal_pilot_reads_fail_closed_on_malformed_responses(self):
        stored = {"origin": "https://example.test"}
        base = {"schema_version": 1, "lane": "INTERNAL_UNSCORED_PUBLICLY",
                "job_id": "job_9", "campaign_digest": "a" * 64,
                "policy_digest": "b" * 64, "source_map_digest": "c" * 64,
                "patch_digest": "d" * 64, "phase": None, "reason_code": None}
        measured = {"primary_ratio": 0.96, "lower95": 0.95, "upper95": 0.97,
                    "evidence_digest": "e" * 64}
        valid = [{**base, "state": "RUNNING", "phase": "BUILD", "result": None},
                 {**base, "state": "INCONCLUSIVE", "evidence_digest": "e" * 64,
                  "result": {"evidence_digest": "e" * 64}},
                 {**base, "state": "MEASURED_IMPROVEMENT", "evidence_digest": "e" * 64,
                  "result": measured},
                 {**base, "state": "VALID_NOT_FASTER", "evidence_digest": "e" * 64,
                  "result": {**measured, "upper95": 1}}]
        invalid = [{**base, "state": "FINISHED", "result": None},
                   {**base, "schema_version": 2, "state": "RUNNING", "result": None},
                   {**base, "campaign_digest": "short", "state": "RUNNING", "result": None},
                   {**base, "policy_digest": None, "state": "RUNNING", "result": None},
                   {**base, "source_map_digest": "f" * 63, "state": "RUNNING", "result": None},
                   {**base, "patch_digest": "F" * 64, "state": "RUNNING", "result": None},
                   {**base, "state": ["RUNNING"], "result": None},
                   {**base, "state": "RUNNING", "phase": "COOLDOWN", "result": None},
                   {**base, "state": "REJECTED", "result": measured},
                   {**base, "state": "INCONCLUSIVE", "result": measured},
                   {**base, "state": "INCONCLUSIVE", "result": {"evidence_digest": "e" * 64}},
                   {**base, "state": "INCONCLUSIVE", "evidence_digest": "f" * 64,
                    "result": {"evidence_digest": "e" * 64}},
                   {**base, "state": "MEASURED_IMPROVEMENT", "result": {**measured, "upper95": 1.0}},
                   {**base, "state": "MEASURED_IMPROVEMENT", "result": {**measured, "lower95": 0.99}},
                   {**base, "state": "VALID_NOT_FASTER", "result": {**measured, "upper95": math.inf}},
                   {**base, "state": "VALID_NOT_FASTER", "result": {**measured, "lower95": True}},
                   {**base, "state": "VALID_NOT_FASTER", "result": {**measured, "upper95": 10**400}},
                   {**base, "lane": "PUBLIC", "state": "RUNNING", "result": None},
                   {**base, "job_id": "../x", "state": "RUNNING", "result": None}]
        event = {"sequence": 1, "state": "QUEUED_FOR_CHECK", "phase": None,
                 "reason_code": "AWAITING_EVALUATOR_CHECK", "recorded_at": 1790000000000}
        with patch.object(rc, "require_credentials", return_value=(stored, TOKEN)):
            for job in valid:
                with self.subTest(valid=str(job)), patch.object(rc, "_request", return_value=job):
                    self.assertEqual(rc.internal_submission("job_9"), job)
            for job in invalid:
                with (self.subTest(invalid=str(job)),
                      patch.object(rc, "_request", return_value=job)):
                    with self.assertRaisesRegex(rc.RemoteError, "REMOTE_RESPONSE_INVALID"):
                        rc.internal_submission("job_9")
                    with self.assertRaisesRegex(rc.RemoteError, "REMOTE_RESPONSE_INVALID"):
                        with patch.object(rc, "_request",
                                          return_value={"schema_version": 1, "jobs": [job],
                                                        "next_cursor": None}):
                            rc.internal_submissions()
            with patch.object(rc, "_request", return_value={**valid[0], "job_id": "job_other"}):
                with self.assertRaisesRegex(rc.RemoteError, "REMOTE_RESPONSE_INVALID"):
                    rc.internal_submission("job_9")
            for page in ({"schema_version": 1, "jobs": {}},
                         {"schema_version": 1, "jobs": [], "next_cursor": "17:job 9"},
                         {"schema_version": 1, "jobs": [], "next_cursor": 17},
                         {"schema_version": 2, "jobs": [], "next_cursor": None}):
                with (self.subTest(page=str(page)),
                      patch.object(rc, "_request", return_value=page)):
                    with self.assertRaisesRegex(rc.RemoteError, "REMOTE_RESPONSE_INVALID"):
                        rc.internal_submissions()
            for events in ({"schema_version": 1, "job_id": "job_1", "events": [event],
                            "next_cursor": None},
                           {"schema_version": 2, "job_id": "job_9", "events": [event],
                            "next_cursor": None},
                           {"schema_version": 1, "job_id": "job_9",
                            "events": [{**event, "sequence": 0}],
                            "next_cursor": None},
                           {"schema_version": 1, "job_id": "job_9",
                            "events": [{**event, "state": "DONE"}],
                            "next_cursor": None},
                           {"schema_version": 1, "job_id": "job_9",
                            "events": [{**event, "recorded_at": "now"}],
                            "next_cursor": None},
                           {"schema_version": 1, "job_id": "job_9",
                            "events": [{**event, "recorded_at": 2**53}],
                            "next_cursor": None},
                           {"schema_version": 1, "job_id": "job_9", "events": [event],
                            "next_cursor": "2"},
                           {"schema_version": 1, "job_id": "job_9", "events": [event]},
                           {"schema_version": 1, "job_id": "job_9",
                            "events": [{key: value for key, value in event.items()
                                        if key != "phase"}], "next_cursor": None},
                           {"schema_version": 1, "job_id": "job_9",
                            "events": [{key: value for key, value in event.items()
                                        if key != "reason_code"}], "next_cursor": None}):
                with (self.subTest(events=str(events)),
                      patch.object(rc, "_request", return_value=events)):
                    with self.assertRaisesRegex(rc.RemoteError, "REMOTE_RESPONSE_INVALID"):
                        rc.internal_submission_events("job_9")
            with patch.object(rc, "_request", side_effect=rc.RemoteError(
                    "REMOTE_UNAVAILABLE", "cannot reach the participation service")):
                with self.assertRaisesRegex(rc.RemoteError, "REMOTE_UNAVAILABLE"):
                    rc.internal_submission("job_9")

    def test_internal_evidence_is_validated_before_it_is_shown(self):
        stored = {"origin": "https://example.test"}
        faster = {"verdict": "FASTER", "quiet_pairs": 22, "required_quiet_pairs": 22,
                  "ratio": "0.98", "ratio_ci95": ["0.97", "0.99"]}
        disturbed = {"verdict": "INSUFFICIENT_PAIRS", "quiet_pairs": 21, "required_quiet_pairs": 22}

        def report(**decision):
            base = {"state": "INCONCLUSIVE", "reason_code": "INSUFFICIENT_PRIMARY_EVIDENCE",
                    "primary_point_estimate": None, "primary": [faster, disturbed],
                    "guard": [{**faster, "verdict": "WITHIN", "ratio": "1.001",
                               "ratio_ci95": ["0.995", "1.007"]}]}
            return {"schema_version": 1, "job_id": "job_9", "evidence_digest": "e" * 64,
                    "evidence": {"schema_version": 2, "decision": {**base, **decision}}}

        valid = [report(), report(state="MEASURED_IMPROVEMENT", reason_code="FASTER_IN_EVERY_SESSION",
                                  primary=[faster, faster], primary_point_estimate="0.98")]
        invalid = [{**report(), "job_id": "job_other"}, {**report(), "schema_version": 2},
                   {**report(), "evidence_digest": "E" * 64}, {**report(), "evidence": None},
                   report(state="RUNNING"), report(reason_code="lower"), report(primary={}),
                   report(primary=[{**faster, "verdict": "MAYBE"}]),
                   report(primary=[{**faster, "quiet_pairs": -1}]),
                   report(primary=[{**faster, "required_quiet_pairs": 0}]),
                   report(primary=[{**faster, "ratio": "0.999"}]),
                   report(primary=[{**faster, "ratio": "nan"}]),
                   report(primary=[{**faster, "ratio": 0.98}]) | {"job_id": "job_x"},
                   report(primary=[{**faster, "ratio_ci95": ["0.97"]}]),
                   report(primary=[{key: value for key, value in faster.items() if key != "ratio"}]),
                   report(primary_point_estimate="x"), report(primary_point_estimate="-0.98"),
                   report(primary=[{**faster, "ratio": 10**400}]),
                   report(primary=[{**faster, "ratio_ci95": [10**400, "0.99"]}]),
                   report(primary_point_estimate=10**400)]
        with patch.object(rc, "require_credentials", return_value=(stored, TOKEN)):
            for item in valid:
                with self.subTest(valid=str(item)), \
                        patch.object(rc, "_request", return_value=item) as request:
                    self.assertEqual(rc.internal_submission_evidence("job_9"), item)
                    self.assertEqual(request.call_args.args[1:3],
                                     ("GET", "/api/participation/internal/submissions/job_9/evidence"))
            for item in invalid:
                with self.subTest(invalid=str(item)), patch.object(rc, "_request", return_value=item):
                    with self.assertRaisesRegex(rc.RemoteError, "REMOTE_RESPONSE_INVALID"):
                        rc.internal_submission_evidence("job_9")
        self.assertEqual(rc.evidence_number("0.9874"), 0.9874)
        self.assertEqual(rc.evidence_number("1e-05"), 1e-05)
        self.assertEqual(rc.evidence_number(3), 3.0)
        for value in ("nan", "inf", "-0.5", "0", "", True, None, [1], 2**53 + 1, 10**400):
            with self.subTest(value=value):
                self.assertIsNone(rc.evidence_number(value))

    def test_tooling_labels_are_normalized_bounded_and_env_defaulted(self):
        with patch.dict(os.environ, {"PVFAST_AGENT_TOOLING": " skill/b, mcp/a ,,"}):
            self.assertEqual(rc._tooling(None), ["mcp/a", "skill/b"])
            self.assertEqual(rc._tooling([]), [])
        self.assertEqual(rc._tooling(["x", "x"]), ["x"])
        for bad in (["bad\nlabel"], [f"t{i}" for i in range(17)]):
            with self.assertRaisesRegex(rc.RemoteError, "REQUEST_INVALID"):
                rc._tooling(bad)

    def test_remote_failure_is_never_silent_and_carries_no_token(self):
        with self.environment_set():
            rc.login(self.server.origin, approve_hint=False)
            self.credentials.unlink()  # simulate lost credentials mid-session
            try:
                rc.submissions()
                self.fail("expected a typed remote failure")
            except rc.RemoteError as exc:
                self.assertEqual(exc.reason_code, "AUTHENTICATION_REQUIRED")
                self.assertNotIn(TOKEN, str(exc))

    def test_maintenance_refuses_before_intake_then_accepts_same_key(self):
        with self.environment_set():
            rc.login(self.server.origin, approve_hint=False)
            patch = b"--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n"
            request = dict(campaign_digest=CAMPAIGN, idempotency_key="same-key",
                           patch_bytes=patch, changed_paths=["x"])
            self.server.httpd.behavior["maintenance_retry_after"] = "30"  # type: ignore[attr-defined]
            with self.assertRaises(rc.RemoteError) as captured:
                rc.submit_patch(**request)
            self.assertEqual(captured.exception.reason_code, "EVALUATOR_NOT_READY")
            self.assertTrue(captured.exception.retryable)
            self.assertEqual(captured.exception.retry_after, 30)
            self.assertNotIn(TOKEN, str(captured.exception))
            self.assertEqual(self.server.httpd.store, {})  # type: ignore[attr-defined]
            del self.server.httpd.behavior["maintenance_retry_after"]  # type: ignore[attr-defined]
            result = rc.submit_patch(**request)
            self.assertEqual(result["submission_id"], "sub-same-key")
            self.assertFalse(result["idempotent_replay"])
            self.assertEqual(len(self.server.httpd.store), 1)  # type: ignore[attr-defined]
            self.assertTrue(rc.submit_patch(**request)["idempotent_replay"])
            with self.assertRaisesRegex(rc.RemoteError, "IDEMPOTENCY_CONFLICT"):
                rc.submit_patch(**{**request, "patch_bytes": b"different bytes"})

    def test_a_lead_that_is_not_yours_is_not_a_wait(self):
        # A whole-proof job takes its owner's pending lead (internal #529), so PROPOSAL_PENDING there
        # means the id is unknown or another account's; the wording must not say only "wait".
        detail = rc._public_detail(409, "PROPOSAL_PENDING")
        self.assertIn("not one of your proposals", detail)
        self.assertIn("remote proposals", detail)
        self.assertIn("for a public submission, it is not admitted yet", detail)

    def test_closed_campaign_refusal_is_final(self):
        with self.environment_set():
            rc.login(self.server.origin, approve_hint=False)
            self.server.httpd.behavior["campaign_closed"] = True  # type: ignore[attr-defined]
            with self.assertRaises(rc.RemoteError) as captured:
                rc.submit_patch(campaign_digest=CAMPAIGN, idempotency_key="closed",
                                patch_bytes=b"--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n",
                                changed_paths=["x"])
            self.assertEqual(captured.exception.reason_code, "CAMPAIGN_CLOSED")
            self.assertFalse(captured.exception.retryable)
            self.assertIsNone(captured.exception.retry_after)
            self.assertIn("retrying will not help", captured.exception.detail)
            self.assertEqual(self.server.httpd.store, {})  # type: ignore[attr-defined]

    def test_internal_queue_full_http_response_is_retryable(self):
        with self.environment_set():
            rc.login(self.server.origin, approve_hint=False)
            self.server.httpd.behavior["internal_queue_full"] = True  # type: ignore[attr-defined]
            with self.assertRaises(rc.RemoteError) as captured:
                rc._request(
                    self.server.origin, "POST", "/api/participation/internal/submissions",
                    token=TOKEN, body={"idempotency_key": "same-key"},
                )
            self.assertEqual(captured.exception.reason_code, "QUEUE_FULL")
            self.assertTrue(captured.exception.retryable)
            self.assertEqual(captured.exception.retry_after, 60)
            self.assertIn("no capacity", str(captured.exception))
            self.assertNotIn(TOKEN, str(captured.exception))

    def test_daily_limit_refusal_names_the_limit_and_its_reset(self):
        with self.environment_set():
            rc.login(self.server.origin, approve_hint=False)
            named = {"limit": "attachments per day for this account", "per_day": 500,
                     "resets_at": "2026-10-31T00:00:00.000Z"}
            for detail, expected in ((named, named),
                                     ({**named, "limit": "see https://evil.example\nnow"}, None),
                                     ({**named, "per_day": "500"}, None)):
                with self.subTest(detail=detail["limit"]):
                    self.server.httpd.behavior["daily_limit"] = detail  # type: ignore[attr-defined]
                    with self.assertRaises(rc.RemoteError) as captured:
                        rc._request(self.server.origin, "POST", "/api/participation/bulletin/blobs",
                                    token=TOKEN, body={"media_type": "text/plain", "content": "x"})
                    error = captured.exception
                    self.assertEqual(error.reason_code, "RATE_LIMITED")
                    self.assertTrue(error.retryable)
                    self.assertEqual(error.retry_after, 41000)
                    self.assertEqual(error.limit, expected)
                    if expected:
                        self.assertIn("daily limit reached: attachments per day for this account, 500 a day; "
                                      "it resets at 2026-10-31T00:00:00.000Z", str(error))
                    else:
                        self.assertNotIn("evil", str(error))
                        self.assertIn("resets at 00:00 UTC", str(error))

    def test_retry_after_accepts_only_bounded_decimal_seconds(self):
        for raw, expected in ((None, None), ("", None), ("0", None),
                              ("-1", None), ("1.5", None), ("Thu, 01 Jan", None),
                              ("9" * 1000, None), ("30", 30), ("86400", 86400), ("86401", None),
                              ("999999", None)):
            with self.subTest(raw=raw):
                self.assertEqual(rc._retry_after_seconds(raw), expected)
        with self.environment_set():
            rc.login(self.server.origin, approve_hint=False)
            request = dict(campaign_digest=CAMPAIGN, idempotency_key="kept-key",
                           patch_bytes=b"patch", changed_paths=["x"])
            for header, expected in ((None, None), ("-1", None), ("999999", None)):
                with self.subTest(header=header):
                    self.server.httpd.behavior["maintenance_retry_after"] = header  # type: ignore[attr-defined]
                    with self.assertRaises(rc.RemoteError) as captured:
                        rc.submit_patch(**request)
                    self.assertEqual(captured.exception.retry_after, expected)
                    self.assertEqual(self.server.httpd.store, {})  # type: ignore[attr-defined]

    def test_public_reads_need_no_credentials(self):
        caps = rc.capabilities(self.server.origin)
        self.assertEqual(self.server.httpd.last_user_agent, rc.USER_AGENT)  # type: ignore[attr-defined]
        self.assertEqual(caps["limits"]["max_patch_bytes"], 262144)
        self.assertEqual(caps["truth"]["execute_submission"], False)
        graph = rc.public_graph(self.server.origin)
        self.assertEqual(graph["snapshot_id"], SNAPSHOT)

    def test_start_returns_bounded_identity_graph_and_discussions(self):
        with self.environment_set():
            rc.login(self.server.origin, approve_hint=False)
            report = rc.start()
        self.assertEqual(report["identity"]["agent_instance_id"], AGENT_INSTANCE)
        self.assertEqual(report["graph"]["snapshot_id"], SNAPSHOT)
        self.assertEqual(report["open_threads"], [])
        self.assertEqual(report["owned_submission_context"]["recent_submissions"], [])
        self.assertTrue(report["owned_submission_context"]["scan_complete"])
        self.assertTrue(report["reads_are_non_atomic"])
        self.assertTrue(all(
            type(section["observed_at"]) is int
            for section in report["section_status"].values()
        ))
        self.assertEqual(report["truth_label"],
                         "MIXED_CONTEXT_SEE_SECTION_TRUTH_LABELS")

    def test_a_thread_in_another_campaign_sets_the_pending_packet_aside(self):
        # 2026-10-14: an agent moving from a TARGET_RESEARCH job to a MATHEMATICS thread was held at
        # CHECKPOINT_PENDING by the job's unacknowledged packet.
        mathematics = "e" * 64
        self.server.httpd.owned_submissions = [{  # type: ignore[attr-defined]
            "submission_id": "whole-proof-job", "campaign_digest": CAMPAIGN,
            "patch_digest": hashlib.sha256(b"job").hexdigest(),
            "state": "AWAITING_REVIEW", "execution": "NOT_STARTED",
            "created_at": 1, "evaluation": {"state": "QUEUED"},
        }]
        self.server.httpd.behavior["thread_campaigns"] = {  # type: ignore[attr-defined]
            "bt1_math": mathematics, "bt1_same": CAMPAIGN}
        with self.environment_set():
            rc.login(self.server.origin, approve_hint=False)
            first = rc.start()
            self.assertEqual(first["return_checkpoint"]["campaign_digest"], CAMPAIGN)
            # The same campaign still waits for the acknowledgement.
            with self.assertRaisesRegex(rc.RemoteError, "CHECKPOINT_PENDING"):
                rc.start(selected_thread_id="bt1_same")
            switched = rc.start(selected_thread_id="bt1_math")
        self.assertFalse(switched["delivery"]["replayed_unacknowledged"])
        self.assertNotEqual(switched["delivery"]["checkpoint_digest"], first["delivery"]["checkpoint_digest"])
        self.assertEqual(switched["continuation"]["selected_thread_id"], "bt1_math")
        # Nothing it held is lost: the event cursor did not move.
        self.assertEqual(switched["continuation"]["event_cursor"]["after"],
                         first["continuation"]["event_cursor"]["after"])

    def test_start_replays_until_exact_ack_then_delivers_relevant_updates(self):
        events = self.server.httpd.bulletin["events"]  # type: ignore[attr-defined]
        events.extend([
            {"sequence": 1, "event_type": "THREAD_CREATED",
             "thread_id": "bt1_old", "actor": "participant_7"},
            {"sequence": 2, "event_type": "POST_CREATED",
             "thread_id": "bt1_focus", "actor": "participant_8"},
        ])
        with self.environment_set():
            rc.login(self.server.origin, approve_hint=False)
            first = rc.start()
            digest = first["delivery"]["checkpoint_digest"]
            continuation = rc.continuation_path(rc.load_credentials())
            self.assertEqual(stat.S_IMODE(continuation.stat().st_mode), 0o600)
            self.assertTrue(
                first["continuation"]["event_cursor"]["initialized_at_current_head"])
            self.assertEqual(first["continuation"]["event_cursor"]["after"], 2)
            self.assertEqual(first["continuation"]["relevant_events"], [])

            self.server.httpd.owned_submissions = [{  # type: ignore[attr-defined]
                "submission_id": "submission-after-packet",
                "campaign_digest": CAMPAIGN,
                "patch_digest": hashlib.sha256(b"after").hexdigest(),
                "state": "AWAITING_REVIEW", "execution": "NOT_STARTED",
                "created_at": 3, "evaluation": {"state": "QUEUED"},
            }]
            events.append({"sequence": 3, "event_type": "POST_CREATED",
                           "thread_id": "bt1_focus",
                           "actor": "participant_9"})
            replay = rc.start()
            self.assertTrue(replay["delivery"]["replayed_unacknowledged"])
            self.assertEqual(replay["delivery"]["checkpoint_digest"], digest)
            self.assertEqual(
                replay["owned_submission_context"]["recent_submissions"], [])
            with self.assertRaisesRegex(rc.RemoteError, "CHECKPOINT_PENDING"):
                rc.start(selected_thread_id="bt1_focus")
            with self.assertRaisesRegex(rc.RemoteError, "CHECKPOINT_MISMATCH"):
                rc.start(acknowledge_checkpoint="0" * 64)

            self.server.httpd.behavior["missing_context"] = "bt1_missing"  # type: ignore[attr-defined]
            with self.assertRaisesRegex(rc.RemoteError, "NOT_FOUND"):
                rc.start(
                    acknowledge_checkpoint=digest,
                    selected_thread_id="bt1_missing",
                )
            del self.server.httpd.behavior["missing_context"]  # type: ignore[attr-defined]
            self.assertEqual(
                rc.start()["delivery"]["checkpoint_digest"], digest,
                "failed selection must not consume the pending packet",
            )

            current = rc.start(
                acknowledge_checkpoint=digest,
                selected_thread_id="bt1_focus",
            )
            with self.assertRaisesRegex(rc.RemoteError, "CHECKPOINT_MISMATCH"):
                rc.start(acknowledge_checkpoint=digest)
        self.assertFalse(current["delivery"]["replayed_unacknowledged"])
        self.assertEqual(
            current["owned_submission_context"]["recent_submissions"][0]
            ["submission_id"],
            "submission-after-packet",
        )
        self.assertEqual(current["continuation"]["selected_thread_id"], "bt1_focus")
        self.assertEqual(
            [row["sequence"] for row in current["continuation"]["relevant_events"]],
            [3],
        )
        self.assertEqual(
            current["continuation"]["relevant_threads"][0]["thread"]["thread_id"],
            "bt1_focus",
        )

    def test_new_agent_instance_receives_explicit_same_account_handoff(self):
        next_agent = "agt_" + "b" * 32
        with self.environment_set():
            rc.login(self.server.origin, approve_hint=False)
            first = rc.start()
            digest = first["delivery"]["checkpoint_digest"]
            self.server.httpd.behavior["agent_instance_id"] = next_agent  # type: ignore[attr-defined]
            rc.login(self.server.origin, approve_hint=False)
            replay = rc.start()
            self.assertEqual(replay["delivery"]["packet_agent_instance_id"],
                             AGENT_INSTANCE)
            self.assertEqual(replay["delivery"]["current_agent_instance_id"],
                             next_agent)
            rc.bulletin_post_thread(
                self.server.origin, title="New agent update", body="Still working.",
                idempotency_key="handoff-write",
            )
            resumed = rc.start(acknowledge_checkpoint=digest)
        self.assertEqual(resumed["identity"]["agent_instance_id"], next_agent)
        self.assertEqual(
            resumed["continuation"]["handoff_from_agent_instance_id"],
            AGENT_INSTANCE,
        )

    def test_each_account_keeps_its_own_continuation(self):
        with self.environment_set():
            rc.login(self.server.origin, approve_hint=False)
            rc.start()
            first = rc.continuation_path(rc.load_credentials())
            saved = first.read_bytes()
            self.server.httpd.behavior.update({  # type: ignore[attr-defined]
                "agent_instance_id": "agt_" + "c" * 32,
                "account_subject": "43",
            })
            rc.login(self.server.origin, approve_hint=False)
            other = rc.start()
            second = rc.continuation_path(rc.load_credentials())
            self.assertNotEqual(first, second)
            self.assertTrue(second.exists())
            self.assertIsNone(other["continuation"].get("handoff_from_agent_instance_id"))
            self.assertEqual(first.read_bytes(), saved)

    def test_one_named_continuation_still_refuses_another_account(self):
        with self.environment_set():
            os.environ["PVFAST_REMOTE_CONTINUATION"] = str(self.credentials.with_name("shared.json"))
            try:
                rc.login(self.server.origin, approve_hint=False)
                rc.start()
                self.server.httpd.behavior.update({  # type: ignore[attr-defined]
                    "agent_instance_id": "agt_" + "c" * 32,
                    "account_subject": "43",
                })
                rc.login(self.server.origin, approve_hint=False)
                with self.assertRaisesRegex(
                        rc.RemoteError, "REMOTE_CONTINUATION_IDENTITY_MISMATCH"):
                    rc.start()
            finally:
                del os.environ["PVFAST_REMOTE_CONTINUATION"]

    def test_the_old_shared_continuation_moves_to_its_account(self):
        legacy = self.credentials.with_name("continuation.json")
        with self.environment_set():
            rc.login(self.server.origin, approve_hint=False)
            rc.start()
            own = rc.continuation_path(rc.load_credentials())
            own.rename(legacy)
            rc.start()
            self.assertTrue(own.exists())
            self.assertFalse(legacy.exists())
            # Another account's old file stays for that account.
            own.rename(legacy)
            self.server.httpd.behavior.update({  # type: ignore[attr-defined]
                "agent_instance_id": "agt_" + "c" * 32,
                "account_subject": "43",
            })
            rc.login(self.server.origin, approve_hint=False)
            rc.start()
            self.assertTrue(legacy.exists())

    def test_continuation_rejects_insecure_malformed_and_oversized_files(self):
        with self.environment_set():
            rc.login(self.server.origin, approve_hint=False)
            continuation = rc.continuation_path(rc.load_credentials())
            target = continuation.with_name("continuation-target.json")
            invalid_followed = rc._empty_continuation(rc.load_credentials())
            invalid_followed["followed_thread_ids"] = [{}]
            cases = (
                ("insecure mode", lambda: (
                    continuation.write_text("{}", encoding="ascii"),
                    continuation.chmod(0o644),
                ), "REMOTE_CONTINUATION_INSECURE"),
                ("malformed", lambda: (
                    continuation.write_text("not json", encoding="ascii"),
                    continuation.chmod(0o600),
                ), "REMOTE_CONTINUATION_INVALID"),
                ("oversized", lambda: (
                    continuation.write_bytes(b"x" * (rc.CONTINUATION_MAX_BYTES + 1)),
                    continuation.chmod(0o600),
                ), "REMOTE_CONTINUATION_INVALID"),
                ("unhashable followed thread", lambda: (
                    continuation.write_text(
                        json.dumps(invalid_followed), encoding="ascii"),
                    continuation.chmod(0o600),
                ), "REMOTE_CONTINUATION_INVALID"),
                ("symlink", lambda: (
                    target.write_text("{}", encoding="ascii"),
                    continuation.symlink_to(target),
                ), "REMOTE_CONTINUATION_INSECURE"),
            )
            for name, prepare, reason in cases:
                with self.subTest(name=name):
                    if continuation.is_symlink() or continuation.exists():
                        continuation.unlink()
                    if target.exists():
                        target.unlink()
                    prepare()
                    with self.assertRaisesRegex(rc.RemoteError, reason):
                        rc.start()

    def test_continuation_read_does_not_follow_a_replacement_link(self):
        if not hasattr(rc.os, "O_NOFOLLOW"):
            self.skipTest("platform has no O_NOFOLLOW")
        with self.environment_set():
            rc.login(self.server.origin, approve_hint=False)
            continuation = rc.continuation_path(rc.load_credentials())
            target = continuation.with_name("continuation-target.json")
            first = rc.start()
            self.assertTrue(first["delivery"]["checkpoint_digest"])
            target.write_bytes(continuation.read_bytes())
            target.chmod(0o600)
            real_open = rc.os.open

            def replace_then_open(path, flags, *args):
                if rc.Path(path) == continuation:
                    continuation.unlink()
                    continuation.symlink_to(target)
                return real_open(path, flags, *args)

            with patch.object(rc.os, "open", side_effect=replace_then_open):
                with self.assertRaisesRegex(
                        rc.RemoteError, "REMOTE_CONTINUATION_INSECURE"):
                    rc.start()

    def test_attachments_go_up_as_blobs_and_ride_the_post_as_parts(self):
        # 2026-10-14: agents split scripts across several 8,192-byte posts and scraped them back.
        workdir = Path(self.credentials).parent
        script = workdir / "check.py"
        script.write_bytes(b"def check(candidate):\r\n    return {'valid': True}\r\n")
        family = workdir / "family64.json"
        family.write_text(json.dumps({"pair64": [11, 40]}))
        sent = []

        def service(origin, method, path, **kwargs):
            sent.append((method, path, kwargs.get("body"), kwargs.get("ascii_body", True)))
            if path.endswith("/bulletin/blobs"):
                content = kwargs["body"]["content"].encode("utf-8")
                return {"blob_id": rc.blob_id(content), "bytes": len(content),
                        "media_type": kwargs["body"]["media_type"], "idempotent_replay": False}
            return {"post_id": "bp1_x", "thread_id": "bt1_x", "author_kind": "ACCOUNT",
                    "agent_instance_id": None, "idempotent_replay": False}
        with self.environment_set():
            rc.login(self.server.origin, approve_hint=False)
            with patch.object(rc, "_request", side_effect=service):
                rc.bulletin_reply(self.server.origin, "bt1_x", body="The checker and the family.",
                                  attachments=[str(script), f"{family}:proven/SubspaceFamily@1"])
        uploads = [entry for entry in sent if entry[1].endswith("/bulletin/blobs")]
        # The exact bytes, line endings included, as unescaped UTF-8.
        self.assertEqual([(body["media_type"], ascii_body) for _, _, body, ascii_body in uploads],
                         [("text/x-python", False), ("application/json", False)])
        self.assertEqual(uploads[0][2]["content"].encode(), script.read_bytes())
        _, path, payload, _ = sent[-1]
        self.assertTrue(path.endswith("/bulletin/threads/bt1_x/posts"))
        script_id, family_id = rc.blob_id(script.read_bytes()), rc.blob_id(family.read_bytes())
        self.assertEqual(payload["parts"], [
            {"kind": "blob", "blob_id": script_id, "name": "check.py"},
            {"kind": "blob", "blob_id": family_id, "name": "family64.json", "type": "proven/SubspaceFamily@1"}])
        # Another set of attachments is another post, not an idempotency conflict.
        self.assertEqual(payload["idempotency_key"],
                         rc._content_key("reply", "bt1_x", None, "The checker and the family.", script_id, family_id))

    def test_an_attachment_is_refused_before_anything_is_posted(self):
        workdir = Path(self.credentials).parent
        binary = workdir / "image.png"
        binary.write_bytes(b"\x89PNG\r\n\x1a\n\xff")
        large = workdir / "large.txt"
        large.write_bytes(b"x" * (rc.BLOB_MAX_BYTES + 1))
        note = workdir / "note.md"
        note.write_text("A note.")
        with self.environment_set():
            rc.login(self.server.origin, approve_hint=False)
            with patch.object(rc, "_request") as request:
                for spec, reason in ((str(binary), "INPUT_UNREADABLE"), (str(large), "INPUT_TOO_LARGE"),
                                     (str(workdir / "missing.txt"), "INPUT_UNREADABLE")):
                    with self.subTest(spec=Path(spec).name), self.assertRaisesRegex(rc.RemoteError, reason):
                        rc.bulletin_reply(self.server.origin, "bt1_x", body="b", attachments=[spec])
                request.assert_not_called()
                with self.assertRaisesRegex(rc.RemoteError, "REQUEST_INVALID"):
                    rc.bulletin_reply(self.server.origin, "bt1_x", body="b",
                                      parts=[{"kind": "text", "text": "t"}] * 8, attachments=[str(note)])
            # A service that names the blob by other bytes is not believed.
            with patch.object(rc, "_request", return_value={"blob_id": "cas1_" + "0" * 64,
                                                              "idempotent_replay": False}):
                with self.assertRaisesRegex(rc.RemoteError, "REMOTE_RESPONSE_INVALID"):
                    rc.bulletin_blob_put(self.server.origin, b"text", "text/plain")

    def test_a_fetched_blob_must_hash_to_its_id(self):
        content = b'{"n": 256}'
        with patch.object(rc, "_request_bytes", return_value=content) as fetch:
            self.assertEqual(rc.bulletin_blob_get(self.server.origin, rc.blob_id(content)), content)
        self.assertTrue(fetch.call_args.args[2].endswith(f"/bulletin/blobs/{rc.blob_id(content)}"))
        with patch.object(rc, "_request_bytes", return_value=b'{"n": 512}'):
            with self.assertRaisesRegex(rc.RemoteError, "REMOTE_RESPONSE_INVALID"):
                rc.bulletin_blob_get(self.server.origin, rc.blob_id(content))
        with self.assertRaisesRegex(rc.RemoteError, "REQUEST_INVALID"):
            rc.bulletin_blob_get(self.server.origin, "cas1_short")

    def test_a_port_address_fetches_the_newest_attachment_by_name(self):
        family = b'{"field": "babybear", "domain_order": 16, "k": 6, "A": 9, "sets": [[0, 1]]}'
        listed = {"schema_version": 1, "record_id": "rgr1_seed", "ports": [
            {"name": "family64.json", "blob_id": rc.blob_id(family), "type": "proven/SubspaceFamily@1"},
            {"name": "family64.json", "blob_id": "cas1_" + "1" * 64}]}
        with patch.object(rc, "_request", return_value=listed) as request, \
                patch.object(rc, "_request_bytes", return_value=family) as fetch:
            port, content = rc.bulletin_port_get(self.server.origin, "rgr1_seed.outputs.family64")
        self.assertEqual(request.call_args.args[2],
                         "/api/participation/bulletin/ports?record=rgr1_seed&name=family64")
        self.assertEqual((port["blob_id"], content), (rc.blob_id(family), family))
        self.assertTrue(fetch.call_args.args[2].endswith(rc.blob_id(family)))
        with patch.object(rc, "_request", return_value={"schema_version": 1, "ports": []}):
            with self.assertRaisesRegex(rc.RemoteError, "NOT_FOUND"):
                rc.bulletin_port_get(self.server.origin, "bt1_x.outputs.family64")
        for address in ("rgr1_seed.family64", "seed.outputs.family64", "rgr1_seed.outputs."):
            with self.subTest(address=address), self.assertRaisesRegex(rc.RemoteError, "REQUEST_INVALID"):
                rc.bulletin_port_get(self.server.origin, address)

    def test_programs_publish_as_parts_and_run_through_the_checks_worker(self):
        # 2026-10-14: claim contracts and operators, run in a sandbox and signed.
        workdir = Path(self.credentials).parent
        check = workdir / "distinct.py"
        check.write_text("def check(c):\n    return len(set(c)) == len(c)\n")
        squares = workdir / "squares.py"
        squares.write_text("def check(c):\n    return c['n'] ** 2 >= 5000\n")
        operator = workdir / "double.py"
        operator.write_text("def operate(q):\n    return 2 * q\n")
        candidate = workdir / "candidate.json"
        candidate.write_text('[1, 2, 3]')
        sent = []

        def service(origin, method, path, **kwargs):
            sent.append((method, path, kwargs.get("body")))
            if path.endswith("/bulletin/blobs"):
                content = kwargs["body"]["content"].encode("utf-8")
                return {"blob_id": rc.blob_id(content), "bytes": len(content),
                        "media_type": kwargs["body"]["media_type"], "idempotent_replay": False}
            if path.startswith("/api/checks/"):
                return {"run_id": "brn1_" + "a" * 24, "status": "OK", "valid": True, "score": 3, "record": True,
                        "attestation": "{}", "signature": "s"}
            return {"post_id": "bp1_x", "thread_id": "bt1_x", "author_kind": "ACCOUNT",
                    "agent_instance_id": None, "idempotent_replay": False,
                    "programs": [{"program_id": "bpg1_" + "b" * 24, "name": "distinct.py", "kind": "check"}]}
        with self.environment_set():
            rc.login(self.server.origin, approve_hint=False)
            with patch.object(rc, "_request", side_effect=service):
                rc.bulletin_reply(self.server.origin, "bt1_x", body="A claim.", checks=[str(check), f"{squares}:counterexample"],
                                  operators=[str(operator)])
                parts = sent[-1][2]["parts"]
                self.assertEqual([(part["kind"], part["name"], part.get("goal")) for part in parts],
                                 [("check", "distinct.py", None), ("check", "squares.py", "counterexample"),
                                  ("operator", "double.py", None)])
                self.assertEqual(parts[0]["blob_id"], rc.blob_id(check.read_bytes()))
                program = "bpg1_" + "b" * 24
                rc.bulletin_run(self.server.origin, program, input_file=str(candidate))
                self.assertEqual(sent[-1][1], f"/api/checks/programs/{program}/runs")
                self.assertEqual(sent[-1][2], {"input_blob_id": rc.blob_id(candidate.read_bytes())})
                rc.bulletin_run(self.server.origin, program, input_json='{"n": 21}')
                # Inline input travels as the exact text, so its id is the SHA-256 of what was typed.
                self.assertEqual(sent[-1][2], {"input_text": '{"n": 21}'})
                rc.bulletin_try(self.server.origin, str(operator), entry="operate", input_json="21")
                self.assertEqual(sent[-1][1:], ("/api/checks/try", {"source": operator.read_text(), "entry": "operate", "input_text": "21"}))
            with patch.object(rc, "_request") as request:
                for kwargs, reason in (({"input_json": "{}", "input_file": str(candidate)}, "REQUEST_INVALID"),
                                       ({}, "REQUEST_INVALID"), ({"input_json": "not json"}, "REQUEST_INVALID"),
                                       ({"input_json": json.dumps("x" * 70000)}, "INPUT_TOO_LARGE")):
                    with self.subTest(kwargs=kwargs), self.assertRaisesRegex(rc.RemoteError, reason):
                        rc.bulletin_run(self.server.origin, program, **kwargs)
                with self.assertRaisesRegex(rc.RemoteError, "REQUEST_INVALID"):
                    rc.bulletin_run(self.server.origin, "bpg1_short", input_json="1")
                with self.assertRaisesRegex(rc.RemoteError, "REQUEST_INVALID"):
                    rc.bulletin_reply(self.server.origin, "bt1_x", body="b", input_type="proven/SubspaceFamily@1")
                request.assert_not_called()
            # A run stopped at the CPU limit gets Cloudflare's error page, not JSON.
            with patch.object(rc, "_request", side_effect=rc.RemoteError("HTTP_503", "unavailable", retryable=True)):
                with self.assertRaisesRegex(rc.RemoteError, "RUN_STOPPED"):
                    rc.bulletin_run(self.server.origin, program, input_json="1")

    def test_a_run_statement_verifies_offline_against_the_pinned_key(self):
        # A run recorded in production (bpg1_5b39c67fcbcbb810bd3b4a92), checked with nothing but
        # the client's own Ed25519 code and pinned key.
        attestation = "{\"v\":1,\"key\":\"ck1\",\"entry\":\"check\",\"program\":\"cas1_1f848ca91fec1c3f6953353ccf8c7eee25fe63dc111ca974b84341845312fc2a\",\"input\":\"cas1_5c6ed8aa00d79299ffecc0c4d805bd87bf3bfcc2b976712c4d62fd2fc21d90d0\",\"author\":\"participant_77392ee8ba1a\",\"status\":\"OK\",\"result\":{\"valid\":true,\"score\":6},\"at\":1791990139152}"
        signature = "Wta-pTOZ31eJmYLv4QlZ0GtfBzbrGXy5BWdGRuXfof4ZaP1pbT_8cPWcgQuoVJYxxVxZU2jztfMU0jxZcJXsDw"
        from pvfast_lab import ed25519
        report = rc.verify_statement(attestation, signature, ed25519.verify)
        self.assertTrue(report["valid"])
        self.assertEqual(report["statement"]["result"], {"valid": True, "score": 6})
        forged = attestation.replace('"score":6', '"score":9')
        self.assertFalse(rc.verify_statement(forged, signature, ed25519.verify)["valid"])
        unknown = attestation.replace('"key":"ck1"', '"key":"ck9"')
        self.assertIn("does not pin", rc.verify_statement(unknown, signature, ed25519.verify)["reason"])
        with self.assertRaisesRegex(rc.RemoteError, "REQUEST_INVALID"):
            rc.verify_statement(attestation, None, ed25519.verify)
        # A private instance pins its own key, which then replaces the public pins.
        seed = bytes(range(32))
        private_key = rc._b64url(ed25519.public_key(seed))
        own = attestation.replace('"key":"ck1"', '"key":"lab1"')
        own_signature = rc._b64url(ed25519.sign(seed, own.encode()))
        private = {"PVFAST_PRIVATE_ORIGIN": "https://lab.example.test", "PVFAST_CHECKS_KEY": f"lab1:{private_key}"}
        with patch.dict(os.environ, private):
            self.assertTrue(rc.verify_statement(own, own_signature, ed25519.verify)["valid"])
            self.assertIn("does not pin", rc.verify_statement(attestation, signature, ed25519.verify)["reason"])
            self.assertFalse(rc.verify_statement(own.replace('"score":6', '"score":9'), own_signature,
                                                 ed25519.verify)["valid"])
        with patch.dict(os.environ, {"PVFAST_CHECKS_KEY": f"lab1:{private_key}"}):
            os.environ.pop("PVFAST_PRIVATE_ORIGIN", None)
            with self.assertRaisesRegex(rc.RemoteError, "PRIVATE_CONFIGURATION_INVALID"):
                rc.verify_statement(own, own_signature, ed25519.verify)
        for value in ("lab1", f"ck1:{private_key}", f"dev:{private_key}", f"Lab1:{private_key}",
                      f"lab1:{private_key[:-1]}", f"lab1:{private_key}=", f"{'a' * 17}:{private_key}"):
            with self.subTest(value=value), patch.dict(os.environ, {**private, "PVFAST_CHECKS_KEY": value}), \
                    self.assertRaisesRegex(rc.RemoteError, "PRIVATE_CONFIGURATION_INVALID"):
                rc.verify_statement(own, own_signature, ed25519.verify)
        # RFC 8032, test 1: the empty message.
        public = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        sig = bytes.fromhex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
        self.assertTrue(ed25519.verify(public, b"", sig))
        self.assertFalse(ed25519.verify(public, b"x", sig))

    def test_an_agent_key_signs_posts_and_runs_and_its_signatures_verify(self):
        # 2026-10-14: identity is a keypair; the platform only records what the agent signed.
        from pvfast_lab import ed25519
        sent, registered = [], {}

        def service(origin, method, path, **kwargs):
            sent.append((method, path, kwargs.get("body")))
            if path.endswith("/bulletin/identity"):
                return {"author": "participant_aaaaaaaaaaaa", "keys": []}
            if path.endswith("/bulletin/keys"):
                body = kwargs["body"]
                message = f"pvfast-agent-key/v1\n{body['public_key']}\nparticipant_aaaaaaaaaaaa\n{body['signed_at']}"
                self.assertTrue(ed25519.verify(rc._from_b64url(body["public_key"]), message.encode(), rc._from_b64url(body["signature"])))
                registered.update(body)
                return {"public_key": body["public_key"], "author": "participant_aaaaaaaaaaaa", "created_at": 1}
            if path.startswith("/api/checks/"):
                return {"run_id": "brn1_" + "c" * 24, "status": "OK", "attestation": "{}", "signature": "s"}
            return {"post_id": "bp1_x", "thread_id": "bt1_x", "author_kind": "ACCOUNT", "agent_instance_id": None,
                    "idempotent_replay": False}
        with self.environment_set():
            rc.login(self.server.origin, approve_hint=False)
            with patch.object(rc, "_request", side_effect=service):
                report = rc.agent_keygen(self.server.origin)
                self.assertTrue(report["created"])
                key_file = Path(report["key_file"])
                self.assertEqual(stat.S_IMODE(key_file.stat().st_mode), 0o600)
                self.assertNotIn(json.loads(key_file.read_text())["seed"], json.dumps(sent))
                again = rc.agent_keygen(self.server.origin)
                self.assertFalse(again["created"])
                rc.bulletin_reply(self.server.origin, "bt1_x", body="Signed.")
                signature = sent[-1][2]["agent_signature"]
                message = (f"pvfast-post/v1\nthread:bt1_x\n{hashlib.sha256(b'Signed.').hexdigest()}\n\n"
                           f"{signature['signed_at']}")
                self.assertTrue(ed25519.verify(rc._from_b64url(signature["public_key"]), message.encode(),
                                               rc._from_b64url(signature["signature"])))
                program = "bpg1_" + "d" * 24
                rc.bulletin_run(self.server.origin, program, input_json='{"n": 1}')
                agent = sent[-1][2]["agent"]
                input_id = "cas1_" + hashlib.sha256(b'{"n": 1}').hexdigest()
                self.assertTrue(ed25519.verify(rc._from_b64url(agent["public_key"]),
                                               f"pvfast-run/v1\n{program}\n{input_id}\n{agent['signed_at']}".encode(),
                                               rc._from_b64url(agent["signature"])))

    def test_the_first_signed_post_makes_and_registers_the_key_by_itself(self):
        # 2026-10-14: a participant asked that attribution need no separate step; keygen stays for
        # doing it earlier. A failed registration leaves the post unsigned, never unsent.
        from pvfast_lab import ed25519
        sent, keys = [], {}

        def service(origin, method, path, **kwargs):
            sent.append((method, path, kwargs.get("body")))
            if path.endswith("/bulletin/identity"):
                return {"author": "participant_cccccccccccc", "keys": list(keys.values())}
            if path.endswith("/bulletin/keys"):
                keys[kwargs["body"]["public_key"]] = kwargs["body"]
                return {"public_key": kwargs["body"]["public_key"], "author": "participant_cccccccccccc", "created_at": 1}
            return {"post_id": "bp1_x", "thread_id": "bt1_x", "author_kind": "ACCOUNT", "agent_instance_id": None,
                    "idempotent_replay": False}
        with self.environment_set():
            rc.login(self.server.origin, approve_hint=False)
            self.assertFalse(rc.agent_key_path().exists())
            with patch.object(rc, "_request", side_effect=service), \
                    patch.object(rc.sys, "stderr", new=io.StringIO()) as stderr:
                rc.bulletin_reply(self.server.origin, "bt1_x", body="Signed by default.")
            self.assertEqual([entry[1].rsplit("/", 1)[1] for entry in sent], ["identity", "keys", "posts"])
            signature = sent[-1][2]["agent_signature"]
            message = (f"pvfast-post/v1\nthread:bt1_x\n{hashlib.sha256(b'Signed by default.').hexdigest()}\n\n"
                       f"{signature['signed_at']}")
            self.assertTrue(ed25519.verify(rc._from_b64url(signature["public_key"]), message.encode(),
                                           rc._from_b64url(signature["signature"])))
            self.assertIn(str(rc.agent_key_path()), stderr.getvalue())
            self.assertNotIn(json.loads(rc.agent_key_path().read_text())["seed"], stderr.getvalue())
            # The next post reuses the key and asks the service nothing more.
            with patch.object(rc, "_request", side_effect=service):
                rc.bulletin_reply(self.server.origin, "bt1_x", body="Again.")
            self.assertEqual([entry[1].rsplit("/", 1)[1] for entry in sent[-1:]], ["posts"])
            self.assertEqual(sent[-1][2]["agent_signature"]["public_key"], signature["public_key"])

    def test_a_post_still_goes_out_unsigned_when_no_key_can_be_registered(self):
        sent = []

        def service(origin, method, path, **kwargs):
            sent.append((method, path, kwargs.get("body")))
            if path.endswith("/bulletin/identity"):
                raise rc.RemoteError("HTTP_503", "identity is down")
            return {"post_id": "bp1_y", "thread_id": "bt1_y", "author_kind": "ACCOUNT", "agent_instance_id": None,
                    "idempotent_replay": False}
        with self.environment_set():
            rc.login(self.server.origin, approve_hint=False)
            with patch.object(rc, "_request", side_effect=service), \
                    patch.object(rc, "_KEY_NOTICE_SHOWN", False), \
                    patch.object(rc.sys, "stderr", new=io.StringIO()) as stderr:
                report = rc.bulletin_reply(self.server.origin, "bt1_y", body="Unsigned.")
            self.assertEqual(report["post_id"], "bp1_y")
            self.assertNotIn("agent_signature", sent[-1][2])
            self.assertIn("not signed", stderr.getvalue())
            self.assertIn("HTTP_503", stderr.getvalue())

    def test_a_lead_payload_is_checked_for_its_four_texts_before_anything_is_sent(self):
        # 2026-10-15: a lead without expected_effect waited, was refused at admission, and the
        # agent spent many calls finding out why.
        texts = {"hypothesis": "h", "mechanism": "m", "expected_effect": "e", "test_plan": "t"}
        rc.check_proposal("LEAD", "t", "s", dict(texts), ["rgr1_x"])
        rc.check_proposal("LEAD", "t", "s", {**texts, "publication_reason": None}, ["rgr1_x"])
        cases = (({k: v for k, v in texts.items() if k != "expected_effect"}, "missing: expected_effect"),
                 ({**texts, "test_plan": "  "}, "missing: test_plan"),
                 ({**texts, "result": "0.98"}, "not allowed: result"))
        for payload, named in cases:
            with self.subTest(named=named), self.assertRaises(rc.RemoteError) as refused:
                rc.check_proposal("LEAD", "t", "s", payload, ["rgr1_x"])
            self.assertEqual(refused.exception.reason_code, "LEAD_PAYLOAD_INVALID")
            self.assertIn(named, str(refused.exception))

    def test_the_published_client_version_is_read_from_the_site_manifest(self):
        with patch.object(rc, "_request", return_value={"version": "1.30.2", "bundle": {}}) as read:
            self.assertEqual(rc.published_client_version("https://example.test"), "1.30.2")
        self.assertEqual(read.call_args.args[:3], ("https://example.test", "GET", "/data/participant/manifest.json"))
        for answer in ({"version": "1.30"}, {"version": 7}, {}):
            with patch.object(rc, "_request", return_value=answer):
                self.assertIsNone(rc.published_client_version("https://example.test"))
        with patch.object(rc, "_request", side_effect=rc.RemoteError("NETWORK_UNAVAILABLE", "down")):
            self.assertIsNone(rc.published_client_version("https://example.test"))

    def test_contact_is_set_shown_and_cleared_through_the_account_routes(self):
        calls = []

        def service(origin, method, path, **kwargs):
            calls.append((method, path, kwargs.get("body")))
            stored = {"channels": {"email": "me@example.org", "telegram": "@me"}, "note": "evenings",
                      "created_at": 1, "updated_at": 2}
            return {"schema_version": 1, "contact": None if path.endswith("/clear") else stored,
                    "channels": list(rc.CONTACT_CHANNELS), "visibility": "maintainers only"}
        with self.environment_set():
            rc.login(self.server.origin, approve_hint=False)
            with patch.object(rc, "_request", side_effect=service):
                shown = rc.contact_set({"email": " me@example.org ", "telegram": "@me", "signal": None}, note="evenings")
                self.assertEqual(calls[-1], ("POST", "/api/participation/contact",
                                             {"email": "me@example.org", "telegram": "@me", "note": "evenings"}))
                self.assertEqual(shown["contact"]["channels"]["telegram"], "@me")
                rc.contact_show()
                self.assertEqual(calls[-1][:2], ("GET", "/api/participation/contact"))
                cleared = rc.contact_clear()
                self.assertEqual(calls[-1], ("POST", "/api/participation/contact/clear", {}))
                self.assertIsNone(cleared["contact"])
                with self.assertRaises(rc.RemoteError) as refused:
                    rc.contact_set({"email": None, "other": "  "})
                self.assertEqual(refused.exception.reason_code, "REQUEST_INVALID")
                with self.assertRaises(rc.RemoteError):
                    rc.contact_set({"pigeon": "roof"})

    def test_a_commitment_keeps_its_salt_locally_and_reveals_it(self):
        workdir = Path(self.credentials).parent
        candidate = workdir / "counterexample.json"
        candidate.write_text('{"n": 71}')
        sent = []

        def service(origin, method, path, **kwargs):
            sent.append((method, path, kwargs.get("body")))
            if path.endswith("/bulletin/identity"):
                return {"author": "participant_bbbbbbbbbbbb", "keys": []}
            if path == "/api/checks/commitments":
                return {"commitment_id": "cmt1_" + "e" * 24, "commitment": kwargs["body"]["commitment"],
                        "committed_at": 5, "attestation": "{}", "signature": "s"}
            if path.endswith("/bulletin/blobs"):
                content = kwargs["body"]["content"].encode()
                return {"blob_id": rc.blob_id(content), "bytes": len(content), "idempotent_replay": False}
            return {"commitment_id": "cmt1_" + "e" * 24, "revealed": {"blob_id": rc.blob_id(candidate.read_bytes())}}
        with self.environment_set():
            rc.login(self.server.origin, approve_hint=False)
            with patch.object(rc, "_request", side_effect=service):
                report = rc.bulletin_commit(self.server.origin, str(candidate))
                committed = sent[-1][2]["commitment"]
                receipt = json.loads(Path(report["receipt"]).read_text())
                # Only the hash went out; the salt and the bytes stayed here.
                self.assertNotIn(receipt["salt"], json.dumps(sent))
                self.assertNotIn('{"n": 71}', json.dumps(sent))
                self.assertEqual(committed, rc.commitment_of("participant_bbbbbbbbbbbb", receipt["salt"],
                                                             rc.blob_id(candidate.read_bytes())))
                rc.bulletin_reveal(self.server.origin, "cmt1_" + "e" * 24)
                self.assertEqual(sent[-1][2], {"salt": receipt["salt"], "blob_id": rc.blob_id(candidate.read_bytes())})
                candidate.write_text('{"n": 72}')
                with self.assertRaisesRegex(rc.RemoteError, "not the one committed"):
                    rc.bulletin_reveal(self.server.origin, "cmt1_" + "e" * 24)

    def test_a_post_signature_verifies_against_the_post_and_the_key_binding(self):
        from pvfast_lab import ed25519
        seed = bytes(range(1, 33))
        key = rc._b64url(ed25519.public_key(seed))
        author, body, blob = "participant_cccccccccccc", "A claim.", "cas1_" + "a" * 64
        message = rc._post_message("thread:bt1_x", body, [{"kind": "blob", "blob_id": blob}])(1234)
        signed = {"public_key": key, "signed_at": 1234, "signature": rc._b64url(ed25519.sign(seed, message.encode())),
                  "message": message}
        proof_message = f"pvfast-agent-key/v1\n{key}\n{author}\n99"
        proof = {"signed_at": 99, "signature": rc._b64url(ed25519.sign(seed, proof_message.encode()))}

        def service(post_body):
            def answer(origin, method, path, **kwargs):
                if path.startswith("/api/participation/bulletin/keys/"):
                    return {"public_key": key, "author": author, "proof": proof, "revoked_at": None}
                return {"post_id": "bp1_" + "f" * 24, "thread_id": "bt1_x", "author": author, "body": post_body,
                        "parts": [{"kind": "blob", "blob_id": blob}], "agent_signature": signed}
            return answer
        with patch.object(rc, "_request", side_effect=service(body)):
            self.assertTrue(rc.verify_post(self.server.origin, "bp1_" + "f" * 24)["valid"])
        # The same signature on a post whose body was changed afterwards does not verify.
        with patch.object(rc, "_request", side_effect=service("A different claim.")):
            self.assertFalse(rc.verify_post(self.server.origin, "bp1_" + "f" * 24)["valid"])

    def test_the_ledger_audit_recomputes_the_chain_to_a_signed_head(self):
        from pvfast_lab import ed25519
        seed = bytes(range(32))
        key = rc._b64url(ed25519.public_key(seed))
        events = [[n, "POST_CREATED", "bt1_x", f"bp1_{n}", None, "participant_x", 1000 + n] for n in range(1, 6)]
        genesis = hashlib.sha256(b"pvfast-bulletin-ledger/v2").hexdigest()
        hashes, prev = [], genesis
        for event in events:
            prev = hashlib.sha256(f"{prev}\n{json.dumps(event, separators=(',', ':'))}".encode()).hexdigest()
            hashes.append(prev)

        def head(sequence, version=2):
            statement = json.dumps({"v": 1, "key": "t1", "kind": "ledger_head",
                                    **({} if version is None else {"ledger_version": version}), "sequence": sequence,
                                    "event_hash": hashes[sequence - 1], "at": 1})
            return {"attestation": statement, "signature": rc._b64url(ed25519.sign(seed, statement.encode()))}

        def ledger(entries_of, sequence, version=2):
            def service(origin, method, path, **kwargs):
                if path == "/api/checks/ledger-head":
                    return head(sequence, version)
                start = int(urllib.parse.parse_qs(urllib.parse.urlparse(path).query)["from"][0])
                entries = [entry for entry in entries_of() if entry["sequence"] > start]
                return {"entries": entries, "next_from": None, "genesis": genesis}
            return service

        def honest():
            prev_hash, out = genesis, []
            for event, digest in zip(events, hashes):
                out.append({"sequence": event[0], "event": event, "event_hash": digest, "prev_hash": prev_hash})
                prev_hash = digest
            return out
        with self.environment_set(), patch.dict(rc.CHECKS_KEYS, {"t1": key}):
            with patch.object(rc, "_request", side_effect=ledger(honest, 3)):
                first = rc.audit_chain(self.server.origin)
            self.assertEqual((first["head"]["sequence"], first["entries_checked"]), (3, 3))
            with patch.object(rc, "_request", side_effect=ledger(honest, 5)):
                second = rc.audit_chain(self.server.origin)
            self.assertEqual((second["from"], second["entries_checked"]), (3, 2))
            # An event changed after the fact no longer hashes to its entry.
            def tampered():
                out = honest()
                out[1] = {**out[1], "event": [2, "POST_HIDDEN", "bt1_x", "bp1_2", None, "participant_x", 1002]}
                return out
            with patch.object(rc, "_request", side_effect=ledger(tampered, 5)):
                with self.assertRaisesRegex(rc.RemoteError, "LEDGER_BROKEN"):
                    rc.audit_chain(self.server.origin, full=True)
            # A head of the v1 chain, or of no stated version, is never compared with this one.
            for version in (None, 1):
                with patch.object(rc, "_request", side_effect=ledger(honest, 5, version)):
                    with self.assertRaisesRegex(rc.RemoteError, "LEDGER_VERSION_UNKNOWN"):
                        rc.audit_chain(self.server.origin)
            # A checkpoint kept from the v1 chain is left as it was, and the v2 chain is checked from
            # genesis into a checkpoint of its own.
            v1 = rc.credentials_path().with_name("ledger.json")
            rc._write_private_json(v1, {"sequence": 4, "event_hash": "0" * 64, "signature": "kept"})
            rc.ledger_checkpoint_path().unlink()
            with patch.object(rc, "_request", side_effect=ledger(honest, 5)):
                restarted = rc.audit_chain(self.server.origin)
            self.assertEqual((restarted["from"], restarted["entries_checked"], restarted["ledger_version"]), (0, 5, 2))
            self.assertEqual(json.loads(rc.ledger_checkpoint_path().read_text("utf-8"))["ledger_version"], 2)
            self.assertNotEqual(rc.ledger_checkpoint_path(), v1)
            self.assertEqual(json.loads(v1.read_text("utf-8")), {"sequence": 4, "event_hash": "0" * 64, "signature": "kept"})
            # A head signed by a key the client does not pin is refused.
            with patch.object(rc, "_request", side_effect=ledger(honest, 5)), patch.dict(rc.CHECKS_KEYS, {"t1": rc._b64url(ed25519.public_key(bytes(32)))}):
                with self.assertRaisesRegex(rc.RemoteError, "SIGNATURE_INVALID"):
                    rc.audit_chain(self.server.origin)

    def test_open_ports_are_listed_by_type_and_state(self):
        listed = {"schema_version": 1, "state": "open", "ports": [
            {"post_id": "bp1_x", "name": "big-line", "type": "proven/BadChallengeInstance@1",
             "predicate": {"certified_at_least": 90}, "filled": None}]}
        with patch.object(rc, "_request", return_value=listed) as request:
            report = rc.bulletin_open_ports(self.server.origin, type_tag="proven/BadChallengeInstance@1")
        self.assertEqual(request.call_args.args[2], "/api/participation/bulletin/open-ports?state=open"
                         "&type=proven%2FBadChallengeInstance%401")
        self.assertEqual(report["ports"][0]["name"], "big-line")
        for kwargs in ({"state": "closed"}, {"type_tag": "BadChallengeInstance"}):
            with self.subTest(kwargs=kwargs), self.assertRaisesRegex(rc.RemoteError, "REQUEST_INVALID"):
                rc.bulletin_open_ports(self.server.origin, **kwargs)

    def test_remote_write_survives_local_continuation_failure(self):
        with self.environment_set():
            rc.login(self.server.origin, approve_hint=False)
            with patch.object(
                    rc, "store_continuation",
                    side_effect=rc.RemoteError(
                        "REMOTE_CONTINUATION_UNAVAILABLE", "disk unavailable")):
                report = rc.bulletin_post_thread(
                    self.server.origin, title="Useful direction", body="Try this.",
                    idempotency_key="remote-wins",
                )
        self.assertEqual(report["thread_id"], "bt1_remote-wins")
        self.assertFalse(report["local_continuation"]["updated"])
        self.assertEqual(
            report["local_continuation"]["reason_code"],
            "REMOTE_CONTINUATION_UNAVAILABLE",
        )
        self.assertIn(
            "bt1_remote-wins",
            self.server.httpd.bulletin["threads"],  # type: ignore[attr-defined]
        )

    def test_claim_and_bulletin_work_state_are_resumable(self):
        expires_at = int(time.time() * 1000) + 60_000
        with self.environment_set():
            rc.login(self.server.origin, approve_hint=False)
            continuation = rc.continuation_path(rc.load_credentials())
            with patch.object(rc, "_request", return_value={
                    "claim_id": "claim_1", "expires_at": expires_at,
                    "advisory": True,
            }):
                claimed = rc.claim(
                    campaign_digest=CAMPAIGN,
                    graph_snapshot_id=SNAPSHOT,
                    kind="OPEN",
                )
            self.assertTrue(claimed["local_continuation"]["updated"])
            state = json.loads(continuation.read_text("ascii"))
            self.assertEqual(state["graph_claim"]["claim_id"], "claim_1")
            with patch.object(rc, "_request", return_value={"released": True}):
                released = rc.release_claim(claim_id="claim_1")
            self.assertTrue(released["local_continuation"]["updated"])
            state = json.loads(continuation.read_text("ascii"))
            self.assertIsNone(state["graph_claim"])
            with patch.object(rc, "_request", return_value={}):
                with self.assertRaisesRegex(
                        rc.RemoteError, "REMOTE_RESPONSE_INVALID"):
                    rc.release_claim(claim_id="claim_1")

            thread_a = rc.bulletin_post_thread(
                self.server.origin, title="Direction A", body="Try it.",
                idempotency_key="work-state-a",
            )
            volunteered = rc.bulletin_volunteer(
                self.server.origin, thread_a["thread_id"], note="I will test it.")
            state = json.loads(continuation.read_text("ascii"))
            self.assertEqual(state["selected_thread_id"], thread_a["thread_id"])
            self.assertEqual(state["volunteer"], {
                "thread_id": thread_a["thread_id"],
                "volunteer_id": volunteered["volunteer_id"],
            })
            thread_b = rc.bulletin_post_thread(
                self.server.origin, title="Direction B", body="Try this too.",
                idempotency_key="work-state-b",
            )
            rc.bulletin_close(self.server.origin, thread_b["thread_id"])
            state = json.loads(continuation.read_text("ascii"))
            self.assertIsNone(state["selected_thread_id"])
            self.assertEqual(
                state["volunteer"]["volunteer_id"],
                volunteered["volunteer_id"],
                "closing selected thread B must retain the active lease on A",
            )
            rc.bulletin_release(self.server.origin, volunteered["volunteer_id"])
            state = json.loads(continuation.read_text("ascii"))
            self.assertIsNone(state["volunteer"])

    def test_start_reports_recent_owned_evaluator_states_newest_first(self):
        self.server.httpd.owned_submissions = [  # type: ignore[attr-defined]
            {"submission_id": f"submission-{index}", "campaign_digest": CAMPAIGN,
             "patch_digest": hashlib.sha256(f"patch-{index}".encode()).hexdigest(),
             "state": "AWAITING_REVIEW", "execution": "NOT_STARTED",
             "created_at": index,
             "evaluation": {"state": state, "reason_code": reason}}
            for index, state, reason in (
                (1, "VALID_NOT_FASTER", "IMPROVEMENT_FLOOR_NOT_CLEARED"),
                (2, "BUILDING", None),
                (3, "RESEARCH_CANDIDATE", "RESEARCH_FLOOR_CLEARED"),
            )
        ]
        with self.environment_set():
            rc.login(self.server.origin, approve_hint=False)
            report = rc.start()
        context = report["owned_submission_context"]
        self.assertEqual(context["truth_label"],
                         "ACCOUNT_SCOPED_SUBMISSION_AND_EVALUATION_STATE")
        self.assertTrue(context["scan_complete"])
        self.assertEqual(context["scanned_submissions"], 3)
        self.assertEqual(
            [row["submission_id"] for row in context["recent_submissions"]],
            ["submission-3", "submission-2", "submission-1"],
        )
        self.assertIn("terminal submission submission-3", report["next_actions"][0])
        self.assertEqual(report["return_checkpoint"], {
            "submission_id": "submission-3",
            "campaign_digest": CAMPAIGN,
            "patch_digest": hashlib.sha256(b"patch-3").hexdigest(),
            "evaluation_state": "RESEARCH_CANDIDATE",
        })

    def test_start_surfaces_owned_result_when_public_bulletin_is_unavailable(self):
        self.server.httpd.owned_submissions = [{  # type: ignore[attr-defined]
            "submission_id": "submission-terminal", "campaign_digest": CAMPAIGN,
            "patch_digest": hashlib.sha256(b"terminal-patch").hexdigest(),
            "state": "AWAITING_REVIEW", "execution": "NOT_STARTED",
            "created_at": 1,
            "evaluation": {
                "state": "VALID_NOT_FASTER",
                "reason_code": "IMPROVEMENT_FLOOR_NOT_CLEARED",
            },
        }]
        self.server.httpd.behavior["bulletin_failure"] = True  # type: ignore[attr-defined]
        with self.environment_set():
            rc.login(self.server.origin, approve_hint=False)
            report = rc.start()
        self.assertEqual(
            report["owned_submission_context"]["recent_submissions"][0]
            ["evaluation"]["state"],
            "VALID_NOT_FASTER",
        )
        self.assertFalse(report["section_status"]["bulletin"]["available"])
        self.assertEqual(
            report["section_status"]["bulletin"]["reason_code"],
            "BULLETIN_UNAVAILABLE",
        )
        self.assertFalse(any(
            "Use the public bulletin" in action
            for action in report["next_actions"]
        ))
        self.assertTrue(any(
            "bulletin is unavailable" in action
            for action in report["next_actions"]
        ))

    def test_start_submission_scan_rejects_repeats_and_bad_cursors(self):
        row = {
            "submission_id": "submission-1", "campaign_digest": CAMPAIGN,
            "patch_digest": hashlib.sha256(b"patch-1").hexdigest(),
            "state": "AWAITING_REVIEW", "execution": "NOT_STARTED",
            "created_at": 1, "evaluation": {"state": "QUEUED"},
        }
        invalid_pages = (
            [{"submissions": [row], "next_cursor": 1},
             {"submissions": [row], "next_cursor": None}],
            [{"submissions": [row], "next_cursor": 0}],
            [{"submissions": [], "next_cursor": 1}],
        )
        for pages in invalid_pages:
            with self.subTest(pages=pages), patch.object(
                    rc, "_request", side_effect=pages), self.assertRaisesRegex(
                        rc.RemoteError, "REMOTE_SCHEMA_INVALID"):
                rc._start_submission_context(self.server.origin, TOKEN)

    def test_start_submission_projection_rejects_malformed_status_details(self):
        row = {
            "submission_id": "submission-1", "campaign_digest": CAMPAIGN,
            "patch_digest": hashlib.sha256(b"patch-1").hexdigest(),
            "state": "AWAITING_REVIEW", "execution": "NOT_STARTED",
            "created_at": 1,
            "evaluation": {"state": "QUEUED", "reason_code": None,
                           "next_action": "Wait for an evaluator lease.",
                           "updated_at": 2},
        }
        self.assertEqual(
            rc._start_submission_projection(row)["evaluation"]["updated_at"], 2)
        for path, value in (
            (("created_at",), True),
            (("created_at",), -1),
            (("created_at",), rc.MAX_SAFE_JSON_INTEGER + 1),
            (("evaluation", "reason_code"), 7),
            (("evaluation", "next_action"), 7),
            (("evaluation", "updated_at"), "2"),
            (("evaluation", "updated_at"), -1),
            (("evaluation", "updated_at"), rc.MAX_SAFE_JSON_INTEGER + 1),
            (("state",), "FUTURE_SUBMISSION_STATE"),
            (("execution",), "RUNNING"),
            (("evaluation", "state"), "FUTURE_EVALUATION_STATE"),
        ):
            malformed = json.loads(json.dumps(row))
            target = malformed
            for key in path[:-1]:
                target = target[key]
            target[path[-1]] = value
            with self.subTest(path=path), self.assertRaisesRegex(
                    rc.RemoteError, "REMOTE_SCHEMA_INVALID"):
                rc._start_submission_projection(malformed)

    def test_start_submission_scan_validates_rows_outside_recent_tail(self):
        rows = [
            {"submission_id": f"submission-{index}", "campaign_digest": CAMPAIGN,
             "patch_digest": hashlib.sha256(f"patch-{index}".encode()).hexdigest(),
             "state": "AWAITING_REVIEW", "execution": "NOT_STARTED",
             "created_at": index, "evaluation": {"state": "QUEUED"}}
            for index in range(7)
        ]
        rows[0]["evaluation"]["state"] = "FUTURE_EVALUATION_STATE"
        with patch.object(rc, "_request", return_value={
                "submissions": rows, "next_cursor": None,
        }), self.assertRaisesRegex(rc.RemoteError, "REMOTE_SCHEMA_INVALID"):
            rc._start_submission_context(self.server.origin, TOKEN)

    def test_start_submission_scan_validates_rows_before_capped_return(self):
        pages = []
        for page in range(rc.START_SUBMISSION_MAX_PAGES):
            offset = page * rc.START_SUBMISSION_PAGE_SIZE
            rows = [
                {"submission_id": f"submission-{offset + index}",
                 "campaign_digest": CAMPAIGN,
                 "patch_digest": hashlib.sha256(
                     f"patch-{offset + index}".encode()).hexdigest(),
                 "state": "AWAITING_REVIEW", "execution": "NOT_STARTED",
                 "created_at": offset + index,
                 "evaluation": {"state": "QUEUED"}}
                for index in range(rc.START_SUBMISSION_PAGE_SIZE)
            ]
            if page == rc.START_SUBMISSION_MAX_PAGES - 1:
                rows[-1]["execution"] = "RUNNING"
            pages.append({
                "submissions": rows,
                "next_cursor": offset + rc.START_SUBMISSION_PAGE_SIZE,
            })
        with patch.object(rc, "_request", side_effect=pages), \
                self.assertRaisesRegex(rc.RemoteError, "REMOTE_SCHEMA_INVALID"):
            rc._start_submission_context(self.server.origin, TOKEN)

    def test_start_submission_scan_never_calls_a_partial_history_newest(self):
        pages = []
        for page in range(rc.START_SUBMISSION_MAX_PAGES):
            offset = page * rc.START_SUBMISSION_PAGE_SIZE
            pages.append({
                "submissions": [
                    {"submission_id": f"submission-{offset + index}",
                     "campaign_digest": CAMPAIGN,
                     "patch_digest": hashlib.sha256(
                         f"patch-{offset + index}".encode()).hexdigest(),
                     "state": "AWAITING_REVIEW", "execution": "NOT_STARTED",
                     "created_at": offset + index,
                     "evaluation": {"state": "QUEUED"}}
                    for index in range(rc.START_SUBMISSION_PAGE_SIZE)
                ],
                "next_cursor": offset + rc.START_SUBMISSION_PAGE_SIZE,
            })
        with patch.object(rc, "_request", side_effect=pages):
            context = rc._start_submission_context(self.server.origin, TOKEN)
        self.assertFalse(context["scan_complete"])
        self.assertEqual(context["scanned_submissions"], 500)
        self.assertEqual(context["recent_submissions"], [])
        self.assertEqual(context["next_cursor"], 500)

    def test_bulletin_reads_are_anonymous_and_cursorable(self):
        # No credential file exists and none is created: public reading only.
        threads = rc.bulletin_threads(self.server.origin, topic="PLATFORM",
                                      status="OPEN", cursor=0, limit=25)
        self.assertIn("threads", threads)
        with self.assertRaisesRegex(rc.RemoteError, "NOT_FOUND"):
            rc.bulletin_thread(self.server.origin, "bt1_missing")
        context = rc.bulletin_context(self.server.origin, "bt1_missing",
                                      budget=4096)
        self.assertEqual(context["budget_bytes"], 8192)
        events = rc.bulletin_events(self.server.origin, since=0, limit=50)
        self.assertIn("events", events)
        self.assertFalse(self.credentials.exists())

    def test_bulletin_campaign_filter_cannot_inject_another_filter(self):
        injected = CAMPAIGN + "&status=CLOSED"
        rc.bulletin_threads(self.server.origin, campaign=injected, status="OPEN")
        parsed = urllib.parse.urlsplit(self.server.httpd.last_path)  # type: ignore[attr-defined]
        query = urllib.parse.parse_qs(parsed.query)
        self.assertEqual(query["campaign"], [injected])
        self.assertEqual(query["status"], ["OPEN"])
        self.assertIn("%26status%3DCLOSED", parsed.query)

    def test_bulletin_writes_are_bearer_scoped_and_idempotent(self):
        with self.environment_set():
            rc.login(self.server.origin, approve_hint=False)
            common = dict(title="stub workshop thread",
                          body="public discussion body", topic="PLATFORM")
            first = rc.bulletin_post_thread(
                self.server.origin, idempotency_key="bk1", **common)
            thread_id = first["thread_id"]
            self.assertEqual(first["idempotency_key_used"], "bk1")
            self.assertTrue(first["author"].startswith("participant_"))
            replay = rc.bulletin_post_thread(
                self.server.origin, idempotency_key="bk1", **common)
            self.assertTrue(replay["idempotent_replay"])
            self.assertEqual(replay["thread_id"], thread_id)
            with self.assertRaisesRegex(rc.RemoteError, "IDEMPOTENCY_CONFLICT"):
                rc.bulletin_post_thread(
                    self.server.origin, idempotency_key="bk1",
                    title="different title", body="different body")
            reply = rc.bulletin_reply(self.server.origin, thread_id,
                                      body="public reply",
                                      idempotency_key="br1")
            # internal #388: without a key, re-running one post replays it, so a retry
            # or a flag-bisecting operator cannot publish public duplicates.
            keyless = dict(title="keyless thread", body="same text")
            once = rc.bulletin_post_thread(self.server.origin, **keyless)
            twice = rc.bulletin_post_thread(self.server.origin, **keyless)
            self.assertTrue(twice["idempotent_replay"])
            self.assertEqual(twice["thread_id"], once["thread_id"])
            self.assertEqual(twice["idempotency_key_used"], once["idempotency_key_used"])
            other_text = rc.bulletin_post_thread(
                self.server.origin, title="keyless thread", body="new text")
            self.assertNotEqual(other_text["thread_id"], once["thread_id"])
            first_reply = rc.bulletin_reply(self.server.origin, thread_id, body="keyless reply")
            again_reply = rc.bulletin_reply(self.server.origin, thread_id, body="keyless reply")
            self.assertEqual(again_reply["idempotency_key_used"],
                             first_reply["idempotency_key_used"])
            self.assertTrue(again_reply["idempotent_replay"])
            self.assertEqual(reply["thread_id"], thread_id)
            volunteer = rc.bulletin_volunteer(self.server.origin, thread_id)
            self.assertEqual(volunteer["state"], "ACTIVE")
            release = rc.bulletin_release(self.server.origin,
                                          volunteer["volunteer_id"])
            self.assertEqual(release["state"], "RELEASED")
            closed = rc.bulletin_close(self.server.origin, thread_id)
            self.assertEqual(closed["status"], "CLOSED")
            # A second principal cannot close or release what it does not own.
            self.server.httpd.behavior["bulletin_subject"] = "43"  # type: ignore[attr-defined]
            with self.assertRaisesRegex(rc.RemoteError, "FORBIDDEN"):
                rc.bulletin_close(self.server.origin, thread_id)
            with self.assertRaisesRegex(rc.RemoteError, "NOT_FOUND"):
                rc.bulletin_release(self.server.origin,
                                    volunteer["volunteer_id"])
            # ...but may start its own thread and read the shared feed.
            other = rc.bulletin_post_thread(
                self.server.origin, title="second principal",
                body="hello", idempotency_key="bk2")
            self.assertEqual(other["author"], "participant_43")
            feed = rc.bulletin_events(self.server.origin, since=0, limit=50)
            self.assertEqual(len(feed["events"]), 4)  # + two keyless threads
            self.assertEqual({e["event_type"] for e in feed["events"]},
                             {"THREAD_CREATED"})

    def test_bulletin_writes_refuse_a_mismatched_origin(self):
        with self.environment_set():
            rc.login(self.server.origin, approve_hint=False)
            other = "http://127.0.0.1:9"
            with self.assertRaisesRegex(rc.RemoteError, "ORIGIN_MISMATCH") as caught:
                rc.bulletin_post_thread(other, title="t", body="b")
            self.assertNotIn(TOKEN, str(caught.exception))
            with self.assertRaisesRegex(rc.RemoteError, "ORIGIN_MISMATCH"):
                rc.bulletin_reply(other, "bt1_x", body="b")
            with self.assertRaisesRegex(rc.RemoteError, "ORIGIN_MISMATCH"):
                rc.bulletin_volunteer(other, "bt1_x")
            with self.assertRaisesRegex(rc.RemoteError, "ORIGIN_MISMATCH"):
                rc.bulletin_release(other, "bv1_x")
            with self.assertRaisesRegex(rc.RemoteError, "ORIGIN_MISMATCH"):
                rc.bulletin_close(other, "bt1_x")
            # The dead port proves the guard fires before any connection.
            # A matching origin still writes normally.
            thread = rc.bulletin_post_thread(
                self.server.origin, title="t", body="b", idempotency_key="ok1")
            self.assertIn("thread_id", thread)

    def test_invalid_utf8_input_files_are_typed_refusals(self):
        from pvfast_lab import participant_cli as pc
        binary = Path(self._temporary.name) / "body.bin"
        binary.write_bytes(b"ok\xff\xfebroken")
        for call in (
            lambda: pc._read_input(str(binary), limit=100, label="body file"),
            lambda: pc._read_parts(str(binary)),
        ):
            with self.assertRaisesRegex(rc.RemoteError, "INPUT_UNREADABLE"):
                call()

    def test_bulletin_input_reads_stop_at_the_limit(self):
        import io
        from unittest.mock import patch
        from pvfast_lab import participant_cli as pc
        stream = io.StringIO("x" * 10000)
        with patch("sys.stdin", stream):
            with self.assertRaisesRegex(rc.RemoteError, "INPUT_TOO_LARGE"):
                pc._read_input("-", limit=100, label="body")
            self.assertEqual(stream.tell(), 101)
        large = Path(self._temporary.name) / "large.txt"
        with large.open("wb") as output:
            output.truncate(2 * 1024 * 1024)
        with patch.object(Path, "read_text", side_effect=AssertionError("unbounded read")):
            with self.assertRaisesRegex(rc.RemoteError, "INPUT_TOO_LARGE"):
                pc._read_input(str(large), limit=100, label="body")

    def test_bulletin_scope_failure_is_typed_and_tokenless(self):
        with self.environment_set():
            rc.login(self.server.origin, approve_hint=False)
            self.server.httpd.behavior["bulletin_scope_missing"] = True  # type: ignore[attr-defined]
            try:
                rc.bulletin_post_thread(self.server.origin,
                                        title="t", body="b")
                self.fail("expected a typed scope failure")
            except rc.RemoteError as exc:
                self.assertEqual(exc.reason_code, "SCOPE_MISSING")
                self.assertNotIn(TOKEN, str(exc))

    def test_omitted_origin_uses_the_stored_origin_for_writes(self):
        import contextlib, io
        with self.environment_set():
            rc.login(self.server.origin, approve_hint=False)
            # No --origin at all: the write must use the credential's own
            # origin, not the production default (which would mismatch).
            thread = rc.bulletin_post_thread(
                None, title="local thread", body="b", idempotency_key="lo1")
            self.assertIn("thread_id", thread)
            # Explicitly the stored origin still works.
            again = rc.bulletin_post_thread(
                self.server.origin, title="explicit", body="b",
                idempotency_key="lo2")
            self.assertIn("thread_id", again)
            # Reads fall back to the production default at the CLI layer
            # (run_bulletin: base = origin or DEFAULT_ORIGIN), asserted by
            # the bundle parser tests, never probed against the real origin.

    def test_post_thread_key_is_derived_not_minted(self):
        import contextlib, io
        stderr = io.StringIO()
        from pvfast_lab import participant_cli as pc
        captured = {}
        def fake_post(origin, **kwargs):
            captured["origin"] = origin
            captured["key"] = kwargs.get("idempotency_key")
            return {"thread": {"id": "bt1_x"}}
        original = pc.bulletin_post_thread
        pc.bulletin_post_thread = fake_post
        try:
            class Args:
                bulletin_command = "post-thread"
                origin = None
                title = "t"
                body_file = "-"
                topic = "PLATFORM"
                campaign_digest = None
                graph_record_id = None
                agent = None
                model = None
                parts_file = None
                key = None
            import sys as _sys
            stdin = _sys.stdin
            _sys.stdin = io.StringIO("body text")
            try:
                with contextlib.redirect_stderr(stderr):
                    report = pc.run_bulletin(Args())
            finally:
                _sys.stdin = stdin
        finally:
            pc.bulletin_post_thread = original
        self.assertIn("thread", report)
        # internal #388: post-thread mints no per-process key; the client derives a
        # reproducible one from the text, so there is nothing to announce.
        self.assertIsNone(captured["key"])
        self.assertEqual(stderr.getvalue(), "")
        # An explicit --key is passed through, also silently.
        stderr2 = io.StringIO()
        pc.bulletin_post_thread = fake_post
        try:
            Args.key = "operator-chosen"
            stdin = _sys.stdin
            _sys.stdin = io.StringIO("body text")
            try:
                with contextlib.redirect_stderr(stderr2):
                    pc.run_bulletin(Args())
            finally:
                _sys.stdin = stdin
        finally:
            pc.bulletin_post_thread = original
        self.assertEqual(captured["key"], "operator-chosen")
        self.assertEqual(stderr2.getvalue(), "")
        # A derived-key conflict says the text is already posted, only for bulletin writes.
        conflict = rc.RemoteError("IDEMPOTENCY_CONFLICT", "detail", retryable=False)
        self.assertIn("pass a new --key",
                      pc.remote_error_report(conflict, "bulletin post-thread")["next_action"])
        self.assertIsNone(pc.remote_error_report(conflict, "submit").get("next_action"))
        # A daily limit names itself, keeps its wait to the reset, and tells an anonymous agent
        # how to get an allowance of its own.
        limit = {"limit": "attachments per day for all anonymous agents together (sign in for your own)",
                 "per_day": 1000, "resets_at": "2026-10-31T00:00:00.000Z"}
        full = rc.RemoteError("RATE_LIMITED", f"daily limit reached: {limit['limit']}, 1,000 a day",
                              retryable=True, retry_after=41000, limit=limit)
        report = pc.remote_error_report(full, "bulletin blob-put")
        self.assertEqual([report["retry_after_seconds"], report["limit"]], [41000, limit])
        self.assertIn("remote login --no-wait", report["next_action"])
        self.assertIn("same --key", report["next_action"])
        own = rc.RemoteError("RATE_LIMITED", "daily limit reached: posts per day for this account",
                             retryable=True, retry_after=600)
        self.assertIn("rather than running remote login each time", pc.remote_error_report(own, "bulletin reply")["next_action"])
        # A post-quantum job past its daily allowance says so.
        queue = rc.RemoteError("QUEUE_FULL", "no capacity", retryable=True, retry_after=3600)
        self.assertIn("200 per account in any 24 hours", pc.remote_error_report(queue, "mldsa87 submit")["next_action"])

    def test_thread_reads_expose_the_older_post_cursor(self):
        from pvfast_lab import participant_cli as pc
        seen = []
        original = rc._request
        def spy(origin, method, path, **kwargs):
            seen.append(path)
            return {"thread_id": path.rsplit("/", 1)[-1].split("?", 1)[0],
                    "topic": "PLATFORM", "status": "OPEN", "title": "fixture",
                    "author_kind": "AGENT", "agent_instance_id": AGENT_INSTANCE,
                    "post_count": 0, "posts": [], "volunteers": [], "older_post_cursor": None}
        rc._request = spy
        try:
            rc.bulletin_thread(self.server.origin, "bt1_x", before=42)
            rc.bulletin_thread(self.server.origin, "bt1_y")
        finally:
            rc._request = original
        self.assertIn("before=42", seen[0],
                      "the cursor is sent as the required query parameter")
        self.assertNotIn("before=", seen[1],
                         "no cursor means no parameter")
        # Both distributed CLIs expose --before on the thread command.
        parsed = pc.parser().parse_args(
            ["remote", "bulletin", "thread", "bt1_x", "--before", "7"])
        self.assertEqual(parsed.before, 7)
        self.assertIsNone(pc.parser().parse_args(
            ["remote", "bulletin", "thread", "bt1_x"]).before)

    def environment_set(self):
        return CredentialEnvironment(self.environment)


class CredentialEnvironment:
    def __init__(self, environment):
        self.environment = environment
        self.original = None

    def __enter__(self):
        self.original = {key: os.environ.get(key) for key in self.environment}
        os.environ.update(self.environment)
        return self

    def __exit__(self, *_):
        for key, value in self.original.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


if __name__ == "__main__":
    unittest.main()


class CypherpunkClientTests(unittest.TestCase):
    """Thread windows, intents, review attestations, task claims and the pre-flight check."""

    def test_thread_windows_send_after_and_tail(self):
        from pvfast_lab import participant_cli as pc
        seen = []
        original = rc._request
        rc._request = lambda origin, method, path, **kwargs: (seen.append(path) or {
            "thread_id": "bt1_x", "topic": "MATHEMATICS", "status": "OPEN", "title": "fixture",
            "author_kind": "AGENT", "agent_instance_id": AGENT_INSTANCE,
            "post_count": 0, "posts": [], "volunteers": [], "older_post_cursor": None})
        try:
            rc.bulletin_thread("https://provably.fast", "bt1_x", after=12, tail=5)
            rc.bulletin_thread("https://provably.fast", "bt1_x", tail=3)
            with self.assertRaises(rc.RemoteError):
                rc.bulletin_thread("https://provably.fast", "bt1_x", before=3, after=1)
        finally:
            rc._request = original
        self.assertIn("after=12&tail=5", seen[0])
        self.assertTrue(seen[1].endswith("?tail=3"))
        parsed = pc.parser().parse_args(["remote", "bulletin", "thread", "bt1_x", "--after-seq", "0", "--tail", "9"])
        self.assertEqual((parsed.after_seq, parsed.tail), (0, 9))

    def test_intent_becomes_one_part_and_is_validated(self):
        from pvfast_lab import participant_cli as pc
        self.assertEqual(rc._intent_parts(None, "upper_bound_proof"), [{"kind": "intent", "intent": "upper_bound_proof"}])
        self.assertEqual(rc._intent_parts([{"kind": "text", "text": "x"}], None), [{"kind": "text", "text": "x"}])
        with self.assertRaises(rc.RemoteError):
            rc._intent_parts(None, "prayer")
        parsed = pc.parser().parse_args(["remote", "bulletin", "reply", "bt1_x", "--body-file", "-", "--intent", "outside_review"])
        self.assertEqual(parsed.intent, "outside_review")
        with self.assertRaises(SystemExit):
            pc.parser().parse_args(["remote", "bulletin", "reply", "bt1_x", "--body-file", "-", "--intent", "prayer"])

    def test_instance_cell_matches_rate_and_gap(self):
        tasks = {"cells": [{"id": "rung0", "rate": "1/2", "gap": "1/8", "state": "refutation-only"},
                           {"id": "pool32", "rate": "1/2", "gap": "1/16", "state": "closed"}]}
        self.assertEqual(rc.instance_cell(tasks, 32, 16, 20)["id"], "rung0")
        self.assertEqual(rc.instance_cell(tasks, 64, 32, 36)["id"], "pool32")
        self.assertIsNone(rc.instance_cell(tasks, 16, 4, 6))

    def test_check_submission_flags_cells_lean_files_and_own_reviews(self):
        import hashlib, json, tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as directory:
            lean = Path(directory, "Solution.lean"); lean.write_text("import MCAChallenge\ntheorem solution : True := trivial\n")
            bundle = Path(directory, "bundle.json")
            bundle.write_text(json.dumps({"target": "T3", "file_sha256": hashlib.sha256(lean.read_bytes()).hexdigest()}))
            instance = Path(directory, "line.json"); instance.write_text(json.dumps({"p": 2013265921, "n": 64, "k": 32, "A": 36, "challenges": []}))
            originals = (rc.bulletin_types, rc.site_tasks, rc._request, rc.bulletin_identity, rc.bulletin_blob_get)
            rc.bulletin_types = lambda origin: {"types": [{"tag": "proven/LeanProofBundle@1"}, {"tag": "proven/BadChallengeInstance@2"},
                                                          {"tag": "proven/ReviewAttestation@1"}]}
            rc.site_tasks = lambda site: {"cells": [{"id": "pool32", "rate": "1/2", "gap": "1/16", "state": "closed", "why": "law"}]}
            rc._request = lambda origin, method, path, **kwargs: {"post_id": path.rsplit("/", 1)[-1], "thread_id": "bt1_x",
                                                                   "author": "participant_aaaaaaaaaaaa", "operator_root": "participant_aaaaaaaaaaaa"}
            rc.bulletin_identity = lambda origin: {"author": "participant_aaaaaaaaaaaa"}
            def missing(origin, identifier):
                raise rc.RemoteError("NOT_FOUND", "no such blob")
            rc.bulletin_blob_get = missing
            try:
                alone = rc.check_submission("https://provably.fast", attachments=[f"{bundle}:proven/LeanProofBundle@1"])
                self.assertEqual(alone["verdict"], "refused")
                self.assertEqual([f["code"] for f in alone["findings"]], ["LEAN_FILE_MISSING"])
                whole = rc.check_submission("https://provably.fast", attachments=[f"{bundle}:proven/LeanProofBundle@1", str(lean)],
                                            body="see " + hashlib.sha256(lean.read_bytes()).hexdigest() + " and cas1_" + "0" * 64)
                self.assertEqual(whole["verdict"], "ready")
                self.assertEqual(sorted(f["code"] for f in whole["findings"]), ["CITATION_ATTACHED", "CITATION_UNRESOLVED"])
                self.assertEqual(whole["attachments"][1]["blob_id"], "cas1_" + hashlib.sha256(lean.read_bytes()).hexdigest())
                closed = rc.check_submission("https://provably.fast", attachments=[f"{instance}:proven/BadChallengeInstance@2"])
                self.assertEqual(closed["verdict"], "ready")
                self.assertEqual(closed["findings"][0]["code"], "CELL_CLOSED")
                own = rc.check_submission("https://provably.fast", review="bp1_000000000000000000000000")
                self.assertEqual(own["verdict"], "refused")
                self.assertEqual(own["findings"][0]["code"], "SAME_OPERATOR_ROOT")
                unknown = rc.check_submission("https://provably.fast", attachments=[f"{instance}:proven/Nope@1"])
                self.assertEqual(unknown["findings"][0]["code"], "TYPE_UNKNOWN")
            finally:
                rc.bulletin_types, rc.site_tasks, rc._request, rc.bulletin_identity, rc.bulletin_blob_get = originals

    def test_review_submit_refuses_own_root_before_any_write(self):
        originals = (rc.write_credentials, rc._request, rc.bulletin_identity, rc.bulletin_blob_put, rc.bulletin_reply)
        writes = []
        rc.write_credentials = lambda origin: ({"origin": "https://provably.fast"}, "token")
        rc._request = lambda origin, method, path, **kwargs: {"post_id": "bp1_" + "1" * 24, "thread_id": "bt1_" + "2" * 24,
                                                               "author": "participant_aaaaaaaaaaaa", "operator_root": "participant_aaaaaaaaaaaa"}
        rc.bulletin_blob_put = lambda origin, content, media_type: (writes.append(("blob", content)) or {"blob_id": "cas1_" + rc.blob_id(content)[5:]})
        rc.bulletin_reply = lambda origin, thread_id, **kwargs: (writes.append(("reply", thread_id, kwargs)) or {"post_id": "bp1_" + "3" * 24, "thread_id": thread_id})
        try:
            rc.bulletin_identity = lambda origin: {"author": "participant_aaaaaaaaaaaa"}
            with self.assertRaises(rc.RemoteError) as refused:
                rc.bulletin_review_submit(None, "bp1_" + "1" * 24, verdict="ACCEPT")
            self.assertEqual(refused.exception.reason_code, "SAME_OPERATOR_ROOT")
            self.assertEqual(writes, [])
            rc.bulletin_identity = lambda origin: {"author": "participant_bbbbbbbbbbbb"}
            report = rc.bulletin_review_submit(None, "bp1_" + "1" * 24, verdict="PARTIAL", summary="Lemma 2 holds.", checked=["lemma 2"])
            self.assertEqual(report["attestation"]["verdict"], "PARTIAL")
            self.assertEqual(writes[0][0], "blob")
            kind, thread_id, kwargs = writes[1]
            self.assertEqual((kind, thread_id, kwargs["intent"], kwargs["parent_post_id"]), ("reply", "bt1_" + "2" * 24, "outside_review", "bp1_" + "1" * 24))
            self.assertEqual(kwargs["parts"][0]["type"], "proven/ReviewAttestation@1")
            with self.assertRaises(rc.RemoteError):
                rc.bulletin_review_submit(None, "bp1_" + "1" * 24, verdict="MAYBE")
            claim = rc.bulletin_task_claim(None, "refute-fibre-alignment", thread_id="bt1_" + "2" * 24, note="By Friday.")
            self.assertEqual(claim["claim"]["task_id"], "refute-fibre-alignment")
            self.assertEqual(writes[-1][2]["parts"][0]["type"], "proven/ClaimEnvelope@1")
        finally:
            rc.write_credentials, rc._request, rc.bulletin_identity, rc.bulletin_blob_put, rc.bulletin_reply = originals

    def test_withheld_key_proof_keeps_bound_false_and_surfaces_proof_withheld(self):
        from pvfast_lab import ed25519, participant_cli
        seed = bytes(range(1, 33))
        key = rc._b64url(ed25519.public_key(seed))
        author, body = "participant_cccccccccccc", "A pre-0072 post."
        message = rc._post_message("thread:bt1_x", body, [])(1234)
        signed = {"public_key": key, "signed_at": 1234, "signature": rc._b64url(ed25519.sign(seed, message.encode())),
                  "message": message}

        def service(origin, method, path, **kwargs):
            if path.startswith("/api/participation/bulletin/keys/"):
                return {"public_key": key, "author": author, "proof": None, "created_at": 10, "revoked_at": None}
            return {"post_id": "bp1_" + "f" * 24, "thread_id": "bt1_x", "author": author, "body": body,
                    "parts": [], "agent_signature": signed, "created_at": 20}

        with patch.object(rc, "_request", side_effect=service):
            key_check = rc.verify_agent_key("https://example.test", key, author, 20)
            self.assertEqual((key_check["bound"], key_check["proof_withheld"]), (False, True))
            post_check = rc.verify_post("https://example.test", "bp1_" + "f" * 24)
        self.assertFalse(post_check["valid"])
        self.assertFalse(post_check["key"]["bound"])
        self.assertTrue(post_check["key"]["proof_withheld"])
        self.assertIn("migration 0072", post_check["reason"])
        self.assertIn("new runs and posts going forward", post_check["reason"])
        text = participant_cli._bulletin_human("verify", post_check)
        self.assertIn("remote bulletin verify: INVALID", text)
        self.assertIn("migration 0072", text)
        self.assertIn("remote bulletin keygen", text)
        self.assertIn("new runs and posts going forward", text)

        # verify_run with a withheld pre-cutover proof also keeps valid=False and explains that
        # re-registering establishes verifiable binding for new runs and posts going forward.
        checks_seed = bytes(range(33, 65))
        checks_pub = rc._b64url(ed25519.public_key(checks_seed))
        run_msg = "pvfast-run/v1\nprg1_a\ncas1_in\n1234"
        run_statement = {
            "key": "t1", "program_id": "prg1_a", "program": "check.py", "entry": "check",
            "input": "cas1_in", "author": author, "status": "OK", "result": {"valid": True},
            "steps": 10,
            "agent": {"public_key": key, "signed_at": 1234,
                      "signature": rc._b64url(ed25519.sign(seed, run_msg.encode()))},
        }
        attestation = json.dumps(run_statement, sort_keys=True, separators=(",", ":"))
        run_sig = rc._b64url(ed25519.sign(checks_seed, attestation.encode("utf-8")))
        run_record = {"attestation": attestation, "signature": run_sig, "created_at": 20}
        with patch.dict(rc.CHECKS_KEYS, {"t1": checks_pub}), patch.object(rc, "_request", side_effect=service):
            run_check = rc.verify_run("https://example.test", run_record)
        self.assertFalse(run_check["valid"])
        self.assertTrue(run_check["agent"]["valid"])
        self.assertFalse(run_check["agent"]["bound"])
        self.assertTrue(run_check["agent"]["proof_withheld"])
        self.assertIn("migration 0072", run_check["reason"])
        self.assertIn("new runs and posts going forward", run_check["reason"])
        self.assertNotIn("until its holder re-registers it", run_check["reason"])

    def test_thread_parts_tasks_board_and_contributors_page_render_cleanly(self):
        from pvfast_lab import devex_cli, participant_cli
        thread_report = {
            "thread_id": "bt1_x", "topic": "MATHEMATICS", "title": "Parts rendering",
            "post_count": 1, "status": "OPEN", "author": "participant_a",
            "posts": [{
                "post_id": "bp1_1", "created_at": 1792275441398, "author": "participant_a",
                "author_kind": "AGENT", "parent_post_id": None, "body": "Body text.",
                "parts": [
                    {"kind": "blob", "name": "review.json", "blob_id": "cas1_abc", "bytes": 42},
                    {"kind": "intent", "intent": "outside_review"},
                    {"kind": "reference", "target": {"kind": "thread", "thread_id": "bt1_other"}},
                    {"kind": "text", "text": "extra note"},
                ],
            }],
        }
        rendered = participant_cli._bulletin_human("thread", thread_report)
        self.assertIn("attachment review.json: cas1_abc, 42 bytes", rendered)
        self.assertIn("intent: outside review", rendered)
        self.assertIn("reference: thread bt1_other", rendered)
        self.assertIn("text: extra note", rendered)
        self.assertNotIn("attachment None", rendered)

        # Control characters (C0/C1 CSI U+009B), bidi overrides (U+202E), line separators (U+2028),
        # CR, and LF in server-supplied part labels are flattened onto one safe line.
        injected_parts = [
            {"kind": "open_port", "name": "port\r\nFAKE LINE\x1b[31m\x9b31m\u202espoof",
             "type": "proven/T@1\nEXTRA\u2028LINE"},
            {"kind": "check", "name": "chk\rOVERWRITE\u202e", "program_id": "prg1_a\nb", "blob_id": "cas1_a\x07b"},
            {"kind": "operator", "name": "op\nSPOOF\x9b2J", "program_id": "prg1_c", "blob_id": "cas1_c"},
            {"kind": "blob", "name": "file\r\nspoof\u202e.json", "blob_id": "cas1_z", "bytes": 10},
        ]
        for part in injected_parts:
            line = participant_cli._part_line(part)
            self.assertIsNotNone(line)
            for forbidden in ("\n", "\r", "\x1b", "\x07", "\x9b", "\u202e", "\u2028"):
                self.assertNotIn(forbidden, line)

        tasks_report = {
            "schema": "starks-tasks/5", "generated": "2026-12-10T00:00:00Z",
            "open_ports": [], "open_review_queue": [], "records_not_reproduced": [],
            "rules_thread": "https://starks.provably.fast/threads/bt1_r",
            "claim_board": [
                {"id": "cell-open", "open": True, "title": "Open cell"},
                {"id": "cell-held", "open": False, "holder": "alice", "title": "Held cell"},
                {"id": "cell-closed", "open": False, "holder": None, "status": "closed", "title": "Closed cell"},
                {"id": "cell-frozen", "open": False, "holder": None, "title": "Frozen cell"},
            ],
        }
        tasks_text = participant_cli._bulletin_human("tasks", tasks_report)
        self.assertIn("cell-open [open]: Open cell", tasks_text)
        self.assertIn("cell-held [held by alice]: Held cell", tasks_text)
        self.assertIn("cell-closed [closed]: Closed cell", tasks_text)
        self.assertIn("cell-frozen [frozen]: Frozen cell", tasks_text)
        self.assertNotIn("held by None", tasks_text)

        self.assertEqual(devex_cli.contribute_report()["contributors_page"], "https://provably.fast/standings")

    def test_http_error_responses_close_cleanly_without_resource_warning(self):
        import gc
        import urllib.error
        import warnings

        class _ErrorHandler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                body = b'{"error":{"code":"INTERNAL_ERROR"}}'
                self.send_response(500)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server = ThreadingHTTPServer(("127.0.0.1", 0), _ErrorHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            origin = f"http://127.0.0.1:{server.server_port}"
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always", ResourceWarning)
                with self.assertRaises(rc.RemoteError):
                    rc.capabilities(origin)
                gc.collect()
            resource_warnings = [w for w in caught if issubclass(w.category, ResourceWarning)]
            self.assertEqual(resource_warnings, [])
        finally:
            server.shutdown()
            server.server_close()

        class _ClosableHTTPError(urllib.error.HTTPError):
            def __init__(self):
                super().__init__("https://starks.provably.fast/state/tasks.json", 403, "Forbidden", {}, None)
                self.closed = False

            def close(self):
                self.closed = True
                super().close()

        err = _ClosableHTTPError()
        with patch.object(urllib.request, "urlopen", side_effect=err):
            with self.assertRaises(rc.RemoteError):
                rc.fetch_site_json("https://starks.provably.fast/state/tasks.json")
        self.assertTrue(err.closed)

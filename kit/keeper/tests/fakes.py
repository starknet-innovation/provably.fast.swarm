"""The bulletin API as an in-memory fake, and a base test case with a fresh state directory."""
import json
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from . import ROOT

import anthropic  # the stub in tests/stubs
from responder import config, platform, policy

HOUSE = "participant_house00000"   # the keeper's own bulletin actor in these tests


def now_ms():
    return int(time.time() * 1000)


def event(sequence, thread_id, post_id, actor, created_at=None, event_type="POST_CREATED"):
    return {"sequence": sequence, "thread_id": thread_id, "post_id": post_id, "actor": actor,
            "event_type": event_type, "created_at": created_at if created_at is not None else now_ms()}


def triage_says(wants_reply=True, kind="question"):
    return anthropic.response(json.dumps({"kind": kind, "wants_reply": wants_reply, "reason": "test"}))


def draft_says(reply="Thanks. The count is certified at n = 32; a second team should rerun it.",
               confidence="high", needs_human=False):
    return anthropic.response(json.dumps({"reply": reply, "confidence": confidence, "needs_human": needs_human,
                                          "reason": "test", "kind": "claim"}))


class FakeGrant:
    def __init__(self, state_dir):
        self.state_dir = state_dir

    def token(self):
        return "test-grant"


class FakePlatform:
    """What the keeper reads and writes, kept in lists and dicts. Every write lands in `writes`."""

    def __init__(self):
        self.feed = []   # bulletin events, oldest first
        self.threads = {}
        self.blobs = {}
        self.writes = []
        self.site = {"contributions": []}
        self.put_blob_error = None
        self.window = None   # a size: each thread read serves that many posts, older ones by cursor, as the API pages

    def add_thread(self, thread_id, title, posts):
        self.threads[thread_id] = {"thread_id": thread_id, "title": title, "status": "OPEN", "posts": posts}

    def install(self, case):
        names = ("events", "thread", "thread_before", "post_detail", "thread_text", "blob_text",
                 "boot_threads", "graph_records", "records", "open_ports", "site_record", "profiles",
                 "reply", "post", "create_thread", "put_blob")
        for name in names:
            patcher = mock.patch.object(platform, name, getattr(self, name))
            patcher.start()
            case.addCleanup(patcher.stop)
        patcher = mock.patch.object(platform, "Grant", FakeGrant)
        patcher.start()
        case.addCleanup(patcher.stop)

    # reads
    def events(self, since, limit=100, topic=None):
        """A page of events after `since`; next_cursor is the page's last sequence when more follow, as the API gives it."""
        after = [e for e in self.feed if e["sequence"] > since]
        page = after[:limit]
        return {"events": page, "next_cursor": page[-1]["sequence"] if len(after) > limit else None}

    def thread(self, thread_id, before=None):
        if thread_id not in self.threads:
            raise platform.PlatformError(404, "THREAD_NOT_FOUND")
        t = self.threads[thread_id]
        if not self.window:
            return t
        older = [p for p in t["posts"] if before is None or p["sequence"] < before]
        page = older[-self.window:]
        return {**t, "posts": page, "truncated_posts": len(older) > len(page),
                "older_post_cursor": page[0]["sequence"] if page else None}

    def thread_before(self, thread_id, before):
        return self.thread(thread_id, before)

    def post_detail(self, post_id):
        for t in self.threads.values():
            for p in t["posts"]:
                if p["post_id"] == post_id:
                    return p
        raise platform.PlatformError(404, "POST_NOT_FOUND")

    def thread_text(self, thread_id):
        return "\n\n".join(f"[{p['post_id']}] {p['author']}: {p.get('body', '')}" for p in self.thread(thread_id)["posts"])

    def blob_text(self, blob_id):
        if blob_id not in self.blobs:
            raise platform.PlatformError(404, "BLOB_NOT_FOUND")
        value = self.blobs[blob_id]
        return value.decode() if isinstance(value, bytes) else value   # as the platform decodes a blob

    def boot_threads(self):
        return [{"thread_id": t["thread_id"], "title": t["title"], "updated_at": now_ms(),
                 "post_count": len(t["posts"])} for t in self.threads.values()]

    def graph_records(self):
        return []

    def records(self, topic=None):
        return {"instances": [], "parameters": []}

    def open_ports(self, state="open"):
        return {"ports": []}

    def site_record(self):
        return self.site

    def profiles(self):
        return {}

    # writes
    @staticmethod
    def _gated(body):
        """Refuse a post that did not come through Duties._publish with a body its gate passes."""
        frame = sys._getframe()
        while frame is not None:
            if frame.f_code.co_name == "_publish" and frame.f_globals.get("__name__") == "responder.duties":
                kind = frame.f_locals["kind"]
                assert frame.f_locals["body"] == body, "the body changed after the gate"
                assert policy.publishable(body, kind) == [], policy.publishable(body, kind)
                return
            frame = frame.f_back
        raise AssertionError("a post that did not pass Duties._publish")

    def _written(self, kind, **fields):
        if kind != "blob":
            self._gated(fields["body"])
        self.writes.append({"kind": kind, **fields})
        return {"post_id": f"bp1_house{len(self.writes):04d}", "thread_id": fields.get("thread_id") or "bt1_new",
                "author": HOUSE}

    def reply(self, grant, thread_id, parent_post_id, body, idempotency_key, model=None, parts=None):
        return self._written("reply", thread_id=thread_id, parent_post_id=parent_post_id, body=body,
                             idempotency_key=idempotency_key, model=model, parts=parts)

    def post(self, grant, thread_id, body, idempotency_key, parts=None, model=None):
        return self._written("post", thread_id=thread_id, body=body, idempotency_key=idempotency_key, parts=parts)

    def create_thread(self, grant, title, body, idempotency_key, parts=None, model=None):
        return self._written("thread", title=title, body=body, idempotency_key=idempotency_key, parts=parts)

    def put_blob(self, grant, content, media_type="text/markdown"):
        if self.put_blob_error:
            raise self.put_blob_error
        self.blobs[f"cas1_blob{len(self.blobs):04d}"] = content
        self.writes.append({"kind": "blob", "content": content, "media_type": media_type})
        return {"blob_id": f"cas1_blob{len(self.blobs) - 1:04d}"}


class KeeperCase(unittest.TestCase):
    """A fresh state directory, dry mode, no Telegram link, a model credential, the stub SDK reset
    and the fake platform installed."""

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(dir=ROOT))
        credential = self.dir / "model-key"
        credential.write_text("test-key\n")
        self.set_config(STATE_DIR=self.dir / "state", LEAN_SPOOL=self.dir / "state" / "lean", MODE="dry",
                        TELEGRAM="", CREDENTIAL_FILE=str(credential))
        anthropic.reset()
        self.platform = FakePlatform()
        self.platform.install(self)
        # Every state database a test opens is closed when it ends, not whenever the collector finds it.
        connect = sqlite3.connect
        def connect_and_close_later(*args, **kwargs):
            db = connect(*args, **kwargs)
            self.addCleanup(db.close)
            return db
        self.patch(sqlite3, connect=connect_and_close_later)

    def set_config(self, **values):
        self.patch(config, **values)

    def patch(self, target, **values):
        for name, value in values.items():
            patcher = mock.patch.object(target, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def replies(self):
        return [w for w in self.platform.writes if w["kind"] == "reply"]

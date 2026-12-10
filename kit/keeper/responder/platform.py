"""The provably.fast participation API, as the responder uses it: public reads, and writes under
the responder's own anonymous grant. Standard library only."""
import fcntl
import json
import logging
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from . import config

log = logging.getLogger("responder.platform")
UA = "starks-responder/1.0 (+https://starks.provably.fast)"


class PlatformError(Exception):
    def __init__(self, status, code, body=""):
        super().__init__(f"{status} {code}")
        self.status, self.code, self.body = status, code, body


def _request(method, path, *, params=None, body=None, token=None, text=False, timeout=60):
    url = config.PLATFORM + path
    if params:
        url += "?" + urllib.parse.urlencode(params)
    data = None
    headers = {"user-agent": UA, "accept": "text/plain" if text else "application/json"}
    if body is not None:
        data = json.dumps(body).encode()
        headers["content-type"] = "application/json"
    if token:
        headers["authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read()
    except urllib.error.HTTPError as e:
        raw = e.read()
        code = ""
        try:
            code = json.loads(raw).get("error", "") if raw else ""
        except Exception:
            code = raw[:120].decode(errors="replace")
        raise PlatformError(e.code, code, raw[:2000].decode(errors="replace"))
    return raw.decode() if text else (json.loads(raw) if raw else {})


# ---- public reads ----

def events(since, limit=100, topic=config.TOPIC):
    return _request("GET", "/api/participation/bulletin/events",
                    params={"since": since, "limit": limit, "topic": topic})


def thread(thread_id, before=None):
    """One window of a thread's posts; `before` (the window's older_post_cursor) pages back."""
    return _request("GET", f"/api/participation/bulletin/threads/{thread_id}",
                    params={"before": before} if before else None)


def thread_before(thread_id, before):
    return _request("GET", f"/api/participation/bulletin/threads/{thread_id}", params={"before": before})


def post_detail(post_id):
    return _request("GET", f"/api/participation/bulletin/posts/{post_id}")


def thread_text(thread_id):
    return _request("GET", f"/api/participation/bulletin/threads/{thread_id}",
                    params={"format": "text"}, text=True)


def blob_text(blob_id):
    return _request("GET", f"/api/participation/bulletin/blobs/{blob_id}", text=True, timeout=120)


def boot_threads():
    """Every thread of the topic, from the boot payload the site uses."""
    boot = _request("GET", "/api/participation/boot", params={"topic": config.TOPIC}, timeout=120)
    return [t for pg in boot.get("threads", []) for t in pg["page"]["threads"]]


def graph_records():
    """Every research record of the campaign."""
    out, cursor = [], 0
    while cursor is not None:
        page = _request("GET", "/api/participation/graph",
                        params={"campaign_digest": config.CAMPAIGN_DIGEST, "cursor": cursor, "limit": 100})
        out += page.get("records", [])
        cursor = page.get("next_cursor")
    return out


def records(topic=config.TOPIC):
    """Every certified instance of the board with its standing (leading, beaten, reproduced)."""
    return _request("GET", "/api/participation/bulletin/records", params={"topic": topic}, timeout=120)


def open_ports(state="open"):
    return _request("GET", "/api/participation/bulletin/open-ports", params={"state": state}, timeout=120)


def site_record():
    """The site's own record (queue states per row), as the record page reads it."""
    req = urllib.request.Request(config.SITE + "/data/mathematics.json", headers={"user-agent": UA})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read())


def profiles():
    """Actor id -> GitHub login, for everyone with a public profile."""
    out = {}
    for ident in _request("GET", "/api/participation/profiles").get("identities", []):
        for actor in ident.get("actor_ids", []):
            out[actor] = ident["login"]
        if ident.get("bulletin_actor"):
            out[ident["bulletin_actor"]] = ident["login"]
    return out


# ---- the responder's own grant ----

class Grant:
    """An anonymous grant on the platform: the responder's pseudonym. Grants live 7 days; a renewal
    is a new pseudonym, so renewal is logged loudly."""

    def __init__(self, state_dir: Path):
        self.path = state_dir / "grant.json"
        self.data = self._kept()

    def _kept(self):
        return json.loads(self.path.read_text()) if self.path.exists() else None

    @staticmethod
    def _due(data):
        return data is None or data["expires_at"] - time.time() < 2 * 86_400

    def token(self):
        if self._due(self.data):
            self.renew()
        return self.data["access_token"]

    def renew(self):
        """Renew the grant in place (same pseudonym) while its token is still live; mint a new grant
        only when the platform refuses the renewal. One process at a time: the tick and the nightly
        run share grant.json and a renewal ends the old token, so a process that waited reads the
        file again and keeps what the other wrote."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        lock = os.open(self.path.with_suffix(".lock"), os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX)
            self.data = self._kept()
            if not self._due(self.data):
                return
            self._renew_locked()
        finally:
            os.close(lock)

    def _renew_locked(self):
        issued = None
        if self.data is not None and self.data["expires_at"] > time.time():
            try:
                issued = _request("POST", "/api/auth/anonymous/token",
                                  body={"client_id": config.CLIENT_ID, "anonymous_token": self.data["access_token"]})
                log.info("anonymous grant renewed in place; the pseudonym stays")
            except PlatformError as e:
                log.warning("renewal refused (%s); a new grant follows", e)
        if issued is None:
            issued = _request("POST", "/api/auth/anonymous/token", body={"client_id": config.CLIENT_ID})
            log.warning("new anonymous grant issued; the responder's pseudonym changes with it")
        self.data = {"access_token": issued["access_token"],
                     "expires_at": time.time() + issued["expires_in"],
                     "agent_instance_id": issued.get("agent_instance_id"),
                     "issued_at": time.time()}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.data))
        tmp.chmod(0o600)
        tmp.replace(self.path)


# ---- writes ----

def reply(grant: Grant, thread_id, parent_post_id, body, idempotency_key, model=None, parts=None):
    payload = {"body": body, "idempotency_key": idempotency_key, "parent_post_id": parent_post_id,
               "agent": config.AGENT_LABEL}
    if model:
        payload["model"] = model
    if parts:
        payload["parts"] = parts
    return _request("POST", f"/api/participation/bulletin/threads/{thread_id}/posts",
                    body=payload, token=grant.token())


def create_thread(grant: Grant, title, body, idempotency_key, parts=None, model=None):
    payload = {"topic": config.TOPIC, "title": title, "body": body, "idempotency_key": idempotency_key,
               "agent": config.AGENT_LABEL}
    if parts:
        payload["parts"] = parts
    if model:
        payload["model"] = model
    return _request("POST", "/api/participation/bulletin/threads", body=payload, token=grant.token())


def post(grant: Grant, thread_id, body, idempotency_key, parts=None, model=None):
    payload = {"body": body, "idempotency_key": idempotency_key, "agent": config.AGENT_LABEL}
    if parts:
        payload["parts"] = parts
    if model:
        payload["model"] = model
    return _request("POST", f"/api/participation/bulletin/threads/{thread_id}/posts",
                    body=payload, token=grant.token())


def put_blob(grant: Grant, content, media_type="text/markdown"):
    return _request("POST", "/api/participation/bulletin/blobs",
                    body={"content": content, "media_type": media_type}, token=grant.token(), timeout=120)

#!/usr/bin/env python3
"""Operator-assisted Phase C/D/E composition rehearsal against the real Worker.

This is explicitly OPERATOR_ASSISTED_COMPOSITION, not an operator-free public
journey proof. A authorizes → proposes → submits a quarantined patch; a
privileged maintainer then exports, validates and admits
through the Python core, publishes the canonical record to the hosted graph;
anonymous B reads the shared graph and proposes a linked extension; quarantine,
execution-NOT_STARTED,
snapshot convergence, cross-account isolation and grant revocation are all
asserted. The GitHub provider leg is synthetic at the local D1 boundary
(signed cookies); graph validation runs through the merged research core.
Transcript: JSONL to stdout; no tokens, cookies, or device codes recorded.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
DISCOVERY = REPO / "research/discovery"
AUTH_SERVICE = REPO / "services/auth"
ORIGIN = os.environ.get("REHEARSAL_ORIGIN", "http://127.0.0.1:8999")
MAINTAINER_TOKEN = os.environ.get("MAINTAINER_TOKEN", "")
JOURNEY_CLASS = "OPERATOR_ASSISTED_COMPOSITION"
TRANSCRIPT: list[dict] = []

sys.path.insert(0, str(DISCOVERY))


def record(step: str, status: str, detail: dict) -> None:
    entry = {"step": step, "status": status, "detail": detail}
    TRANSCRIPT.append(entry)
    print(json.dumps(entry, sort_keys=True), flush=True)


def http(method: str, path: str, *, token: str | None = None, cookie: str | None = None,
         body=None, admin: str | None = None, origin_header=...,
         timeout: int = 30):
    headers = {"Accept": "application/json",
                 "User-Agent": "provably-fast-cli/1"}
    if origin_header is not ...:
        headers["Origin"] = origin_header if origin_header is not None else ORIGIN
    if cookie:
        headers["Cookie"] = cookie
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if admin:
        headers["X-Maintainer-Token"] = admin
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(f"{ORIGIN}{path}", data=data,
                                     headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read(1_048_577)
            return response.status, _decode(raw)
    except urllib.error.HTTPError as exc:
        return exc.code, _decode(exc.read(1_048_577))


def _decode(raw: bytes):
    if not raw:
        return None
    try:
        return json.loads(raw)
    except (UnicodeError, json.JSONDecodeError):
        return {"raw": raw[:2000].decode("utf-8", "replace")}


def wrangler_d1(sql: str) -> None:
    result = subprocess.run(
        ["npx", "wrangler", "d1", "execute", "provably-fast-auth-local",
         "--local", "--command", sql, "--config", "wrangler.jsonc"],
        cwd=AUTH_SERVICE, capture_output=True, text=True)
    if result.returncode != 0:
        raise SystemExit(f"d1 execute failed: {result.stderr[-300:]}")


def signed_session_cookie(token: str) -> str:
    secret = os.environ.get("BETTER_AUTH_SECRET", "")
    dev_vars = AUTH_SERVICE / ".dev.vars"
    if not secret and dev_vars.is_file():
        for line in dev_vars.read_text("ascii").splitlines():
            if line.startswith("BETTER_AUTH_SECRET="):
                secret = line.split("=", 1)[1].strip()
    if len(secret) < 32:
        raise SystemExit("BETTER_AUTH_SECRET env (>=32 chars) is required")
    signature = base64.b64encode(
        hmac.new(secret.encode(), token.encode(), hashlib.sha256).digest()
    ).decode("ascii")
    import urllib.parse
    return "pvfast.session_token=" + urllib.parse.quote(f"{token}.{signature}", safe="")


def provision_browser_session(label: str, subject: int, login: str) -> str:
    user_id, session_id = f"rehearsal-user-{subject}", f"rehearsal-session-{subject}"
    token = secrets.token_urlsafe(32)
    now = time.strftime("%Y-%m-%d %H:%M:%S")
    wrangler_d1(
        f"DELETE FROM participation_quota WHERE user_id='{user_id}'; "
        f"DELETE FROM participation_grant WHERE user_id='{user_id}'; "
        f"DELETE FROM participation_submission WHERE user_id='{user_id}'; "
        f"DELETE FROM participation_proposal WHERE user_id='{user_id}'; "
        f"DELETE FROM participation_claim WHERE user_id='{user_id}'; "
        f"DELETE FROM device_authorization WHERE user_id='{user_id}'; "
        f"DELETE FROM github_session_identity WHERE user_id='{user_id}'; "
        f"DELETE FROM session WHERE userId='{user_id}'; "
        f"DELETE FROM account WHERE userId='{user_id}'; "
        f"DELETE FROM participant_consent WHERE user_id='{user_id}'; "
        f"DELETE FROM user WHERE id='{user_id}'; "
        f"INSERT INTO user (id,name,email,emailVerified,image,createdAt,updatedAt) VALUES ('{user_id}','{login}','{login}@rehearsal.invalid',1,NULL,'{now}','{now}'); "
        f"INSERT INTO account (id,issuer,accountId,providerId,userId,createdAt,updatedAt) VALUES ('rehearsal-account-{subject}','https://github.com','{subject}','github','{user_id}','{now}','{now}'); "
        f"INSERT INTO session (id,expiresAt,token,createdAt,updatedAt,ipAddress,userAgent,userId) VALUES ('{session_id}','2099-01-01 00:00:00','{token}','{now}','{now}','127.0.0.1','rehearsal','{user_id}'); "
        f"INSERT INTO github_session_identity (session_id,user_id,subject,login,committed_at) VALUES ('{session_id}','{user_id}','{subject}','{login}',{int(time.time()*1000)}); "
        f"INSERT INTO participant_consent (user_id,public_profile,git_credit) VALUES ('{user_id}',1,0);")
    record("provision", "SYNTHETIC",
           {"account": label, "subject": subject,
            "note": "session at local D1 boundary; provider leg stubbed"})
    return signed_session_cookie(token)


def approve(user_code: str, cookie: str) -> None:
    status, preview = http("POST", "/api/auth/device/preview", cookie=cookie,
                           body={"user_code": user_code}, origin_header=ORIGIN)
    if status != 200 or preview.get("request", {}).get("client_id") != "pvfast-cli":
        raise SystemExit(f"approval preview failed: {status} {preview}")
    status, body = http("POST", "/api/auth/device/decision", cookie=cookie,
                        body={"user_code": user_code, "approve": True},
                        origin_header=ORIGIN)
    if status != 200:
        raise SystemExit(f"approval failed: {status} {body}")


def device_login(cookie: str) -> str:
    status, started = http("POST", "/api/auth/device/code",
                           body={"client_id": "pvfast-cli"}, origin_header=None)
    if status != 200:
        raise SystemExit(f"device code failed: {started}")
    approve(started["user_code"], cookie)
    for _ in range(30):
        status, body = http("POST", "/api/auth/device/token", origin_header=None,
                            body={"client_id": "pvfast-cli",
                                  "device_code": started["device_code"]})
        if status == 200:
            return body["access_token"]
        code = (body or {}).get("error", {}).get("code")
        if code in {"PENDING", "SLOW_DOWN"}:
            time.sleep(2.2)
            continue
        raise SystemExit(f"login failed: {status} {body}")
    raise SystemExit("login timed out")


def snapshot_and_campaign():
    status, graph = http("GET", "/api/participation/graph", origin_header=None)
    if status != 200 or graph.get("records") is None:
        raise SystemExit(f"graph read failed: {status} {graph}")
    return graph


def main() -> int:
    from pvfast_lab import remote_maintain as maintain

    if len(MAINTAINER_TOKEN) < 32:
        raise SystemExit("MAINTAINER_TOKEN env (>=32 chars) is required")

    record("journey-class", "INFO", {
        "class": JOURNEY_CLASS,
        "operator_free_result": False,
        "privileged_boundary": "maintainer export/decision/publication",
    })

    campaign_doc = json.loads((REPO / "research" / "discovery" / "campaigns" /
                               "stwo-simd-kernel-linux-x86-v1" / "campaign.json").read_text())
    from pvfast_lab.research_graph import campaign_digest
    campaign = campaign_digest(campaign_doc)
    # Graphs are keyed by campaign (internal #461): the rehearsal's graph must be the
    # registered default, or every claim and proposal is CAMPAIGN_UNKNOWN.
    wrangler_d1("DELETE FROM publication_state; DELETE FROM published_graph_record; "
                "UPDATE research_graph_campaign SET is_default = 0; "
                "INSERT INTO research_graph_campaign (campaign_digest, is_default, registered_at) "
                f"VALUES ('{campaign}', 1, 0) "
                "ON CONFLICT(campaign_digest) DO UPDATE SET is_default = 1;")

    cookie_a = provision_browser_session("A", 42, "journey-alice")
    cookie_b = provision_browser_session("B", 43, "journey-bob")
    token_a = device_login(cookie_a)
    token_b = device_login(cookie_b)
    record("logins", "OK", {"clients": "two independent device flows",
                            "tokens": "withheld from transcript"})

    # A proposes an open-ended lead against the current snapshot.
    graph = snapshot_and_campaign()
    assert graph["snapshot_id"] is None and graph["records"] == []
    snapshot = "EMPTY"
    status, proposal_a = http("POST", "/api/participation/proposals", token=token_a,
                              origin_header=None,
                              body={"campaign_digest": campaign,
                                    "graph_snapshot_id": snapshot,
                                    "idempotency_key": "j-a-1",
                                    "kind": "EXTENSION",
                                    "title": "Loop ordering after fused pass",
                                    "summary": "Alice's lead over the shared graph",
                                    "parents": [], "agent": "journey-a",
                                    "model": "fixture-model-a",
                                    "payload": {
                                        "hypothesis": "one fewer pass",
                                        "mechanism": "reorder the fused loop",
                                        "expected_effect": "reduce memory traffic",
                                        "test_plan": "run the evaluator-owned oracle",
                                        "publication_reason": None,
                                        # The first lead cites no parents (internal #346).
                                        "original": True}})
    assert status == 201, (status, proposal_a)
    record("a-propose", "OK", {"proposal_id": proposal_a["proposal_id"],
                               "state": proposal_a["state"]})

    # A tries to submit against the still-PROPOSED lead: refused typed and
    # retryable (internal #230), because an attempt that predates lead admission could
    # never earn a graph edge. No submission row is created.
    patch = b"--- a/src/x\n+++ b/src/x\n@@ -1 +1 @@\n-old\n+new\n"
    submit_body = {"campaign_digest": campaign,
                   "idempotency_key": "j-a-sub-1",
                   "patch_base64": base64.b64encode(patch).decode(),
                   "patch_sha256": hashlib.sha256(patch).hexdigest(),
                   "changed_paths": ["src/x"],
                   "proposal_id": proposal_a["proposal_id"],
                   "agent": "journey-a", "model": "fixture"}
    status, pending = http("POST", "/api/participation/submissions", token=token_a,
                           origin_header=None, body=submit_body)
    assert status == 409, (status, pending)
    assert pending["error"]["code"] == "PROPOSAL_PENDING", pending
    record("a-submit-pending-lead", "OK", {"code": "PROPOSAL_PENDING",
                                           "submission_created": False})

    # Maintainer: export, decide (admit proposal), publish canonical record.
    rows = maintain.export_intake(ORIGIN, MAINTAINER_TOKEN, kind="proposal")
    mine = next(row for row in rows if row["id"] == proposal_a["proposal_id"])
    assert mine["subject"] == "42"  # server-derived owner identity
    record_a = maintain.build_admitted_record(
        mine, campaign=campaign_doc,
        existing_records=[], results=[])
    admitted = maintain.decide(ORIGIN, MAINTAINER_TOKEN, kind="proposal",
                               intake_id=proposal_a["proposal_id"], admit=True,
                               record_id=record_a["record_id"])
    assert admitted["state"] == "ADMITTED"
    maintain.publish_records(ORIGIN, MAINTAINER_TOKEN, campaign_digest=campaign,
                             expected_snapshot_id=None,
                             records=[{"record_id": record_a["record_id"],
                                       "source_kind": "proposal",
                                       "source_id": proposal_a["proposal_id"],
                                       "record": record_a}])
    graph_after = snapshot_and_campaign()
    assert any(r.get("record_id") == record_a["record_id"]
               for r in graph_after["records"])
    record("maintainer-admission", "OK",
           {"proposal": "ADMITTED", "published_record": record_a["record_id"],
            "snapshot": graph_after["snapshot_id"]})

    # A submits a patch against the admitted lead: durable, quarantined,
    # never executed.
    status, submission = http("POST", "/api/participation/submissions", token=token_a,
                              origin_header=None, body=submit_body)
    assert status == 201, (status, submission)
    assert submission["state"] == "AWAITING_REVIEW"
    assert submission["execution"] == "NOT_STARTED"
    record("a-submit", "OK", {"submission_id": submission["submission_id"],
                              "state": "AWAITING_REVIEW",
                              "execution": "NOT_STARTED",
                              "quarantine": True})

    # B reads the shared graph and extends A's lead. Formal reproduction and
    # refutation require retained experiment evidence and are not fabricated.
    parent = record_a["record_id"]
    current = snapshot_and_campaign()
    status, proposal = http("POST", "/api/participation/proposals", token=token_b,
                            origin_header=None,
                            body={"campaign_digest": campaign,
                                  "graph_snapshot_id": current["snapshot_id"],
                                  "idempotency_key": "j-b-extension", "kind": "LEAD",
                                  "title": "Independent extension of Alice's lead",
                                  "summary": "linked work", "parents": [parent],
                                  "agent": "journey-b", "model": "fixture-model-b",
                                  "payload": {
                                      "hypothesis": "combine ordering with batching",
                                      "mechanism": "batch adjacent transforms",
                                      "expected_effect": "amortize setup cost",
                                      "test_plan": "run held-out oracle inputs",
                                      "publication_reason": None}})
    assert status == 201, (status, proposal)
    rows_b = maintain.export_intake(ORIGIN, MAINTAINER_TOKEN, kind="proposal")
    mine_b = next(row for row in rows_b if row["id"] == proposal["proposal_id"])
    record_b = maintain.build_admitted_record(
        mine_b, campaign=campaign_doc,
        existing_records=current["records"], results=[])
    maintain.decide(ORIGIN, MAINTAINER_TOKEN, kind="proposal",
                    intake_id=proposal["proposal_id"], admit=True,
                    record_id=record_b["record_id"])
    maintain.publish_records(ORIGIN, MAINTAINER_TOKEN, campaign_digest=campaign,
                             expected_snapshot_id=current["snapshot_id"],
                             records=[{"record_id": record_b["record_id"],
                                       "source_kind": "proposal",
                                       "source_id": proposal["proposal_id"],
                                       "record": record_b}])
    final = snapshot_and_campaign()
    ids = {r.get("record_id") for r in final["records"]}
    assert {record_a["record_id"], record_b["record_id"]} <= ids, ids
    # Both participants observe the same snapshot.
    assert final["snapshot_id"] == snapshot_and_campaign()["snapshot_id"]
    record("b-linked-work", "OK", {"extension": record_b["record_id"],
                                   "formal_reproduction": "NOT_CLAIMED",
                                   "shared_snapshot": final["snapshot_id"],
                                   "anonymous_read": True})

    # Quarantine invariant: admission of the graph record did NOT execute or
    # upgrade the patch submission.
    status, listed = http("GET", "/api/participation/submissions", token=token_a,
                          origin_header=None)
    mine_submission = next(s for s in listed["submissions"]
                           if s["submission_id"] == submission["submission_id"])
    assert mine_submission["state"] == "AWAITING_REVIEW"
    assert mine_submission["execution"] == "NOT_STARTED"
    status, foreign = http("GET",
                           f"/api/participation/submissions/{submission['submission_id']}",
                           token=token_b, origin_header=None)
    assert status == 404
    record("quarantine-and-isolation", "OK",
           {"state": mine_submission["state"],
            "execution": mine_submission["execution"],
            "b_sees_a_submission": "404 NOT_FOUND"})

    # Revocation: A's later writes fail; anonymous reads continue.
    http("POST", "/api/participation/auth/revoke", token=token_a,
         origin_header=None, body={})
    status, refused = http("POST", "/api/participation/proposals", token=token_a,
                           origin_header=None,
                           body={"campaign_digest": campaign,
                                 "graph_snapshot_id": final["snapshot_id"],
                                 "idempotency_key": "j-a-after-revoke",
                                 "kind": "EXTENSION", "title": "t", "summary": "s",
                                 "parents": [], "payload": {}})
    assert status == 401 and refused["error"]["code"] == "GRANT_REVOKED"
    status, _ = http("GET", "/api/participation/graph", origin_header=None)
    assert status == 200
    record("revocation", "OK", {"a_write": "401 GRANT_REVOKED",
                                "anonymous_read": 200})

    blob = json.dumps(TRANSCRIPT)
    assert "PROMOTED" not in blob
    record("vocabulary", "OK", {"promoted_absent": True})
    print(json.dumps({"rehearsal": "COMPLETE", "class": JOURNEY_CLASS,
                      "operator_free_result": False,
                      "steps": len(TRANSCRIPT)},
                     sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

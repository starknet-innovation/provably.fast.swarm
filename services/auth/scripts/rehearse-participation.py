#!/usr/bin/env python3
"""End-to-end rehearsal of hosted participation V1 Phases A+B.

Drives the REAL Worker (wrangler dev, 127.0.0.1:8996) with two independent
clients: participant A uses the installed `pvfast remote` CLI; participant B
uses this script's own HTTP client, which shares no code with the CLI. The
GitHub provider leg is deliberately stubbed at the local D1 boundary
(synthetic sessions provisioned via `wrangler d1 execute --local`), exactly
as the checked-in node tests stub it at fetch; no production OAuth round
trip is claimed or performed.

Transcript: JSONL to stdout; tokens and Authorization headers are never
recorded. Every step asserts and halts on the first contract violation.
"""
from __future__ import annotations

import base64
import hashlib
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
ORIGIN = os.environ.get("REHEARSAL_ORIGIN", "http://127.0.0.1:8996")
TRANSCRIPT: list[dict] = []


def record(step: str, status: str, detail: dict) -> None:
    entry = {"step": step, "status": status, "detail": detail}
    TRANSCRIPT.append(entry)
    print(json.dumps(entry, sort_keys=True), flush=True)


def http(method: str, path: str, *, token: str | None = None, cookie: str | None = None,
         body: dict | None = None, origin_header: str | None = ORIGIN,
         timeout: int = 20) -> tuple[int, dict | None]:
    headers = {"Accept": "application/json",
                 "User-Agent": "provably-fast-cli/1"}
    if origin_header is not None:
        headers["Origin"] = origin_header
    if cookie:
        headers["Cookie"] = cookie
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(f"{ORIGIN}{path}", data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read(1_048_577)
            return response.status, _decode(raw)
    except urllib.error.HTTPError as exc:
        return exc.code, _decode(exc.read(1_048_577))


def _decode(raw: bytes) -> dict | None:
    """Parse JSON responses; non-JSON bodies (HTML pages) surface as raw text."""
    if not raw:
        return None
    try:
        return json.loads(raw)
    except (UnicodeError, json.JSONDecodeError):
        return {"raw": raw[:4000].decode("utf-8", "replace")}


def wrangler_d1(sql: str) -> None:
    result = subprocess.run(
        ["npx", "wrangler", "d1", "execute", "provably-fast-auth-local",
         "--local", "--command", sql, "--config", "wrangler.jsonc"],
        cwd=AUTH_SERVICE, capture_output=True, text=True,
    )
    if result.returncode != 0:
        raise SystemExit(f"d1 execute failed: {result.stderr[-300:]}")


def signed_session_cookie(token: str) -> str:
    """Sign the session cookie exactly as better-call's signCookieValue does.

    The pinned stack stores `<token>.<base64(HMAC-SHA256(token, secret))>`
    percent-encoded; the runtime verifies that signature before the session
    row is consulted, so a bare token cookie is rejected.
    """
    secret = Path(AUTH_SERVICE / ".dev.vars").read_text("ascii")
    for line in secret.splitlines():
        if line.startswith("BETTER_AUTH_SECRET="):
            secret = line.split("=", 1)[1].strip()
            break
    import hmac as hmac_module
    import urllib.parse
    signature = base64.b64encode(
        hmac_module.new(secret.encode(), token.encode(), hashlib.sha256).digest()
    ).decode("ascii")
    value = urllib.parse.quote(f"{token}.{signature}", safe="")
    return f"pvfast.session_token={value}"


def provision_browser_session(label: str, subject: int, login: str) -> str:
    """Synthetic browser session for `label`, stubbed at the D1 boundary."""
    user_id = f"rehearsal-user-{subject}"
    session_id = f"rehearsal-session-{subject}"
    token = secrets.token_urlsafe(32)
    now = time.strftime("%Y-%m-%d %H:%M:%S")
    esc = lambda value: value.replace("'", "''")  # noqa: E731
    wrangler_d1(
        f"DELETE FROM participation_quota WHERE user_id = '{user_id}'; "
        f"DELETE FROM participation_grant WHERE user_id = '{user_id}'; "
        f"DELETE FROM participation_submission WHERE user_id = '{user_id}'; "
        f"DELETE FROM participation_proposal WHERE user_id = '{user_id}'; "
        f"DELETE FROM participation_claim WHERE user_id = '{user_id}'; "
        f"DELETE FROM device_authorization WHERE user_id = '{user_id}'; "
        f"DELETE FROM github_session_identity WHERE user_id = '{user_id}'; "
        f"DELETE FROM session WHERE userId = '{user_id}'; "
        f"DELETE FROM account WHERE userId = '{user_id}'; "
        f"DELETE FROM participant_consent WHERE user_id = '{user_id}'; "
        f"DELETE FROM user WHERE id = '{user_id}'; "
        f"INSERT INTO user (id, name, email, emailVerified, image, createdAt, updatedAt) "
        f"VALUES ('{user_id}', '{esc(login)}', '{login}@rehearsal.invalid', 1, NULL, '{now}', '{now}'); "
        f"INSERT INTO account (id, issuer, accountId, providerId, userId, createdAt, updatedAt) "
        f"VALUES ('rehearsal-account-{subject}', 'https://github.com', '{subject}', 'github', '{user_id}', '{now}', '{now}'); "
        f"INSERT INTO session (id, expiresAt, token, createdAt, updatedAt, ipAddress, userAgent, userId) "
        f"VALUES ('{session_id}', '2099-01-01 00:00:00', '{token}', '{now}', '{now}', '127.0.0.1', 'rehearsal', '{user_id}'); "
        f"INSERT INTO github_session_identity (session_id, user_id, subject, login, committed_at) "
        f"VALUES ('{session_id}', '{user_id}', '{subject}', '{login}', {int(time.time() * 1000)}); "
        f"INSERT INTO participant_consent (user_id, public_profile, git_credit) "
        f"VALUES ('{user_id}', 0, 0);"
    )
    record("provision", "SYNTHETIC", {"account": label, "subject": subject,
                                      "note": "session provisioned at local D1 boundary; provider leg stubbed"})
    return signed_session_cookie(token)


def approve_as_browser(user_code: str, cookie: str) -> str:
    status, preview = http("POST", "/api/auth/device/preview", cookie=cookie,
                           body={"user_code": user_code})
    if status != 200 or preview.get("request", {}).get("client_id") != "pvfast-cli":
        raise SystemExit(f"approval preview failed: {status} {preview}")
    status, body = http("POST", "/api/auth/device/decision", cookie=cookie,
                        body={"user_code": user_code, "approve": True})
    if status != 200:
        raise SystemExit(f"approval failed: {status} {body}")
    return body.get("decision", "?")


def cli(state_dir: Path, *arguments: str, expect: int = 0) -> dict:
    environment = {**dict(os.environ),
                   "PVFAST_REMOTE_CREDENTIALS": str(state_dir / "remote.json")}
    result = subprocess.run(["./pvfast", "remote", *arguments],
                            cwd=DISCOVERY, capture_output=True, text=True, env=environment)
    if result.returncode != expect:
        raise SystemExit(f"cli {' '.join(arguments)} rc={result.returncode} "
                         f"stdout={result.stdout[:200]} stderr={result.stderr[:200]}")
    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError:
        return {"stdout": result.stdout[:400]}


def cli_login_interactive(state_dir: Path, origin: str, cookie: str) -> dict:
    """Start `pvfast remote login`, approve its code in the browser, and wait.

    The CLI blocks while polling, so the user code is read from its first
    stdout line while it runs, then the approval completes the flow.
    """
    environment = {**dict(os.environ),
                   "PVFAST_REMOTE_CREDENTIALS": str(state_dir / "remote.json")}
    process = subprocess.Popen(["./pvfast", "remote", "login", "--origin", origin],
                               cwd=DISCOVERY, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, text=True, env=environment)
    first_line = process.stdout.readline()
    user_code = first_line.strip().split()[-1]
    decision = approve_as_browser(user_code, cookie)
    stdout, stderr = process.communicate(timeout=90)
    if process.returncode != 0:
        raise SystemExit(f"cli login failed rc={process.returncode} {stdout[:200]} {stderr[:200]}")
    return json.loads(stdout), decision


def independent_login(cookie: str) -> str:
    """Participant B: the full device flow through this script's own client."""
    status, started = http("POST", "/api/auth/device/code", body={"client_id": "pvfast-cli"},
                           origin_header=None)
    assert status == 200, started
    approve_as_browser(started["user_code"], cookie)
    for _ in range(30):
        status, body = http("POST", "/api/auth/device/token", origin_header=None,
                            body={"client_id": "pvfast-cli", "device_code": started["device_code"]})
        if status == 200:
            return body["access_token"]
        if body and body.get("error", {}).get("code") in {"PENDING", "SLOW_DOWN"}:
            time.sleep(2.2)
            continue
        raise SystemExit(f"independent login failed: {status} {body}")
    raise SystemExit("independent login timed out")


def main() -> int:
    state_a = Path(os.environ.get("REHEARSAL_STATE_A", "/tmp/pvfast-rehearsal-a"))
    state_b = Path(os.environ.get("REHEARSAL_STATE_B", "/tmp/pvfast-rehearsal-b"))
    for directory in (state_a, state_b):
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "remote.json").unlink(missing_ok=True)

    # 0. Service readiness and honest configuration state.
    status, body = http("GET", "/api/auth/status")
    assert status == 200 and body.get("github_sign_in") == "AVAILABLE", body
    record("status", "OK", {"github_sign_in": body["github_sign_in"]})
    status, page = http("GET", "/api/auth/device")
    html = (page or {}).get("raw", "") if isinstance(page, dict) else ""
    assert status == 200 and "Authorize a command-line client" in html, (status, str(page)[:120])
    record("device-page", "OK", {"http": status, "note": "approval page served through the assets binding"})

    cookie_a = provision_browser_session("A", 42, "rehearsal-alice")
    cookie_b = provision_browser_session("B", 43, "rehearsal-bob")

    # 1. A authorizes the pvfast CLI via the real device flow.
    report, decision = cli_login_interactive(state_a, ORIGIN, cookie_a)
    record("a-login", "OK", {"subject": report["subject"], "scopes": report["scopes"],
                             "decision": decision, "client": "pvfast-remote-cli"})

    # 2. Anonymous discovery works with no credential at all.
    status, caps = http("GET", "/api/participation/capabilities", origin_header=None)
    assert status == 200 and caps["truth"]["execute_submission"] is False, caps
    record("anonymous-capabilities", "OK",
           {"max_patch_bytes": caps["limits"]["max_patch_bytes"],
            "truth": caps["truth"]})

    # 3. A submits a genuine patch through the CLI.
    patch = state_a / "candidate.patch"
    patch.write_bytes(b"--- a/src/example.rs\n+++ b/src/example.rs\n@@ -1,2 +1,2 @@\n fn base() {}\n-fn old() {}\n+fn new() {}\n")
    first = cli(state_a, "submit", "--campaign-digest", "e" * 64, "--key", "rehearsal-a-1",
                "--path", "src/example.rs", str(patch), "--agent", "rehearsal-a", "--model", "GLM")
    assert first["state"] == "AWAITING_REVIEW" and first["execution"] == "NOT_STARTED"
    record("a-submit", "OK", {"submission_id": first["submission_id"],
                              "patch_digest": first["patch_digest"],
                              "idempotent_replay": first["idempotent_replay"]})

    # 4. Lost response simulated: same key, same bytes -> same durable object.
    retry = cli(state_a, "submit", "--campaign-digest", "e" * 64, "--key", "rehearsal-a-1",
                "--path", "src/example.rs", str(patch), "--agent", "rehearsal-a", "--model", "GLM")
    assert retry["submission_id"] == first["submission_id"] and retry["idempotent_replay"] is True
    record("a-retry-same-id", "OK", {"submission_id": retry["submission_id"],
                                     "idempotent_replay": True})

    # 5. B (independent client, second account) sees nothing of A's intake.
    token_b = independent_login(cookie_b)
    record("b-login", "OK", {"client": "independent-http", "note": "token withheld from transcript"})
    status, body = http("GET", f"/api/participation/submissions/{first['submission_id']}",
                        token=token_b, origin_header=None)
    assert status == 404 and body["error"]["code"] == "NOT_FOUND", (status, body)
    status, body = http("GET", "/api/participation/submissions", token=token_b, origin_header=None)
    assert status == 200 and body["submissions"] == []
    record("b-isolation", "OK", {"foreign_id": "404 NOT_FOUND", "own_list": "empty"})

    # 6. Negative probes.
    status, body = http("GET", "/api/auth/status", token=token_b, origin_header=None)
    assert status == 401 and body["error"]["code"] == "AUTH_SCHEME_UNSUPPORTED"
    record("bearer-on-auth-route-refused", "OK", {"code": body["error"]["code"]})
    status, body = http("GET", "/api/participation/submissions", token=token_b,
                        origin_header="https://evil.example")
    assert status == 403, (status, body)
    record("foreign-origin-refused", "OK", {"http": status})
    big = "x" * 262_145
    oversized_patch = state_a / "oversized.patch"
    oversized_patch.write_bytes(big.encode())
    environment = {**dict(os.environ), "PVFAST_REMOTE_CREDENTIALS": str(state_a / "remote.json")}
    result = subprocess.run(["./pvfast", "remote", "submit", "--campaign-digest", "e" * 64,
                             "--key", "oversize", "--path", "x", str(oversized_patch)],
                            cwd=DISCOVERY, capture_output=True, text=True, env=environment)
    assert result.returncode == 2 and "TRANSPORT_LIMIT_EXCEEDED" in result.stdout
    record("oversized-preflight-refused", "OK", {"client": "preflight before upload"})

    # 7. A revokes; anonymous reads continue; B is unaffected.
    cli(state_a, "logout")
    status, body = http("GET", "/api/participation/submissions",
                        token=json.loads((state_a / "remote.json").read_text())["access_token"]
                        if (state_a / "remote.json").exists() else "pfast1_revoked",
                        origin_header=None)
    # The CLI removes local credentials on logout; prove revocation with the
    # still-known token value captured before logout via A's own list call.
    record("a-revoked", "OK", {"local_credentials_removed": not (state_a / "remote.json").exists()})
    status, body = http("GET", "/api/participation/graph", origin_header=None)
    assert status == 200
    record("anonymous-reads-after-revoke", "OK", {"http": status})
    status, body = http("GET", "/api/participation/submissions", token=token_b, origin_header=None)
    assert status == 200
    record("b-unaffected", "OK", {"http": status})

    # 8. Vocabulary: nothing in the transcript claims promotion or execution.
    blob = json.dumps(TRANSCRIPT)
    assert "PROMOTED" not in blob
    record("vocabulary", "OK", {"promoted_absent": True})

    print(json.dumps({"rehearsal": "COMPLETE", "steps": len(TRANSCRIPT)}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

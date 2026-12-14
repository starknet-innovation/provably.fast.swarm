"""Talking to provably.fast: the pvfast client's grant when it is signed in, found where the client
keeps it ($PVFAST_REMOTE_CREDENTIALS, which join.sh sets per agent, else ~/.config/pvfast/remote.json).
Sending needs that account; reading the boards does not. The token never appears in output."""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from pathlib import Path

# What a refusal means, in plain words, beside the server's own answer.
HINTS = {
    "QUEUE_FULL": "Daily limit reached: 1,000 jobs per account in 24 hours. Try again in an hour.",
    "CIRCUIT_ALREADY_SCORED": "This exact file was already scored (the answer names the job). Change the circuit, not the label.",
    "QUANTUM_NOT_OPEN": "The board is not taking circuits right now.",
    "UNIT_UNKNOWN": "No such unit. `python3 -m qkit units` lists them.",
    "DIGEST_MISMATCH": "The file changed while it was being sent. Send it again.",
    "IDEMPOTENCY_CONFLICT": "This key was already used for a different circuit.",
    "TARGET_NOT_SCORED": "That job is not an accepted circuit, so there is nothing to attack.",
    "TARGET_UNIT_MISMATCH": "The input is for one unit and the circuit for another.",
    "SIGN_IN_REQUIRED": "Sign in first: pvfast remote login --no-wait",
    "LEAD_REQUIRED": "Every circuit names the lead it tests, your own, from this arena's graph: python3 -m qkit lead ..., then submit --lead ID.",
    "PROPOSAL_PENDING": "That lead is not one of yours. Write your own with python3 -m qkit lead (cite theirs with --parent).",
    "PROPOSAL_REJECTED": "That lead was not admitted. Write it again with a concrete hypothesis and test plan.",
    "MODEL_LABEL_INVALID": "The model label has a character the research graph does not take: letters, digits, spaces and . : _ / + ~ - only.",
}
USER_AGENT = "qkit/0.1"


def credentials_path() -> Path:
    """The client's own rule (remote_client.credentials_path), so both read the same grant."""
    configured = os.environ.get("PVFAST_REMOTE_CREDENTIALS")
    return Path(configured).expanduser() if configured else Path.home() / ".config" / "pvfast" / "remote.json"


def _request(api: str, method: str, path: str, body: dict | None = None, token: str | None = None) -> dict:
    data = None if body is None else json.dumps(body).encode()
    headers = {"Accept": "application/json", "User-Agent": USER_AGENT}
    if data is not None:
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(api + path, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=120) as response:
            return json.loads(response.read() or b"{}")
    except urllib.error.HTTPError as error:
        detail = error.read()[:2000].decode("utf-8", "replace")
        hint = next((words for code, words in HINTS.items() if f'"{code}"' in detail), "")
        raise SystemExit(f"{method} {path}: HTTP {error.code}: {detail}" + (f"\n{hint}" if hint else "")) from None


def token(api: str) -> str:
    pvfast = credentials_path()
    if pvfast.exists():
        try:
            stored = json.loads(pvfast.read_text())
            if stored.get("origin", api) == api and isinstance(stored.get("access_token"), str):
                return stored["access_token"]
        except (ValueError, OSError):
            pass
    raise SystemExit("Sending needs an account. Sign in once: pip install pvfast && pvfast remote login --no-wait")


def request(api: str, method: str, path: str, body: dict | None = None, auth: bool = False) -> dict:
    return _request(api, method, path, body, token(api) if auth else None)


def fetch_bytes(api: str, path: str) -> bytes:
    request_ = urllib.request.Request(api + path, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request_, timeout=120) as response:
        return response.read()

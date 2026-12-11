"""Remote participation client for the hosted participation V1 API.

Implements the CLI side of docs/HOSTED_PARTICIPATION_V1.md: device
authorization against the auth Worker, durable remote intake, and explicit
remote-only semantics — a remote failure is a typed error, never a silent
fall back to local staging. Credentials live in a per-user file outside any
checkout, are created 0600, and are never printed, logged, or exported.
"""
from __future__ import annotations

import base64
import errno
import hashlib
import json
import datetime as dt
import math
import os
import re
import stat
import sys
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Sequence

try:  # in-repository package import
    from . import ed25519
except ImportError:  # flat import from the distributed bundle
    import ed25519  # type: ignore[no-redef]

CLIENT_ID = "pvfast-cli"
TOKEN_PREFIX = "pfast1_"
PUBLIC_ORIGIN = "https://provably.fast"
DEFAULT_ORIGIN = os.environ.get("PVFAST_PRIVATE_ORIGIN", PUBLIC_ORIGIN)
LOCAL_ORIGIN = "http://127.0.0.1:8996"
REQUEST_TIMEOUT_SECONDS = 30
MAX_RESPONSE_BYTES = 1024 * 1024
USER_AGENT = "provably-fast-cli/1"
# A daily limit asks to wait until it resets at 00:00 UTC, up to a day.
MAX_RETRY_AFTER_SECONDS = 86_400
START_SUBMISSION_PAGE_SIZE = 100
START_SUBMISSION_MAX_PAGES = 5
START_RECENT_SUBMISSIONS = 5
START_EVENT_LIMIT = 50
START_RELEVANT_THREAD_LIMIT = 5
CONTINUATION_SCHEMA_VERSION = 1
CONTINUATION_MAX_BYTES = 2 * 1024 * 1024
CONTINUATION_FOLLOWED_THREAD_LIMIT = 8
MAX_SAFE_JSON_INTEGER = (1 << 53) - 1
SUBMISSION_STATES = frozenset({"AWAITING_REVIEW", "ADMITTED", "REJECTED"})
EXECUTION_STATES = frozenset({"NOT_STARTED"})
EVALUATION_STATES = frozenset({
    "RETAINED_ONLY", "MANUAL_REVIEW_REQUIRED", "ADMISSION_RECORDED",
    "REVIEW_REJECTED", "QUEUED", "BUILDING", "CHECKING", "MEASURING",
    "REPRODUCING", "RESEARCH_CANDIDATE", "VALID_NOT_FASTER", "REJECTED",
    "INFRASTRUCTURE_FAILED",
})

SCHEMA_VERSION = 2
LEGACY_SCHEMA_VERSION = 1
SCOPES = ("claims:write", "proposals:write", "patches:submit", "submissions:read",
            "bulletin:write")
AGENT_INSTANCE_PATTERN = re.compile(r"agt_[0-9a-f]{32}")
LABEL_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+/@ -]{0,127}")
PUBLIC_ID_PATTERN = re.compile(r"[A-Za-z0-9_-]{1,128}")
# Content-addressed attachments: UTF-8 text up to 1 MiB under cas1_ and the SHA-256 of its bytes.
BLOB_MAX_BYTES = 1024 * 1024
BLOB_ID_PATTERN = re.compile(r"cas1_[0-9a-f]{64}")
BLOB_TYPE_PATTERN = re.compile(r"[a-z][a-z0-9-]{0,31}/[A-Z][A-Za-z0-9]{0,63}@[1-9][0-9]{0,3}")
BLOB_MEDIA_TYPES = {".json": "application/json", ".py": "text/x-python", ".md": "text/markdown",
                    ".csv": "text/csv"}
BLOB_PART_LIMIT = 8
# Programs (claim contracts and operators): Python the checks Worker runs and signs for.
PROGRAM_ID_PATTERN = re.compile(r"bpg1_[0-9a-f]{24}")
RUN_ID_PATTERN = re.compile(r"brn1_[0-9a-f]{24}")
PROGRAM_SOURCE_MAX_BYTES = 64 * 1024
# Inline input: the platform keeps an operator query of up to 8 KiB inline and stores a check's
# candidate, or anything larger, as a blob under you.
PROGRAM_INLINE_MAX_BYTES = 64 * 1024
# The checks Worker's signing keys, pinned here so a run verifies without trusting any server.
CHECKS_KEYS = {"ck1": "taqkrl-7GdU3nf_2s95m3H5YTSACoBOevVGrJIVUDK0"}
CHECKS_KEY_ID_PATTERN = re.compile(r"[a-z0-9]{1,16}")
CHECKS_PUBLIC_KEY_PATTERN = re.compile(r"[A-Za-z0-9_-]{43}")
BIOME_CLAIM_ID_PATTERN = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
THREAD_ID_PATTERN = re.compile(r"[A-Za-z0-9_-]{1,64}")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_HEX40 = re.compile(r"[0-9a-f]{40}")


class RemoteError(RuntimeError):
    """A typed remote failure; the message never contains credentials."""

    def __init__(self, reason_code: str, detail: str, *, retryable: bool = False,
                 retry_after: int | None = None, limit: dict[str, Any] | None = None):
        super().__init__(f"{reason_code}: {detail}")
        self.reason_code = reason_code
        self.detail = detail
        self.retryable = retryable
        self.retry_after = retry_after
        # Which daily limit refused the request, when the service names it (_limit_detail).
        self.limit = limit


def credentials_path() -> Path:
    configured = os.environ.get("PVFAST_REMOTE_CREDENTIALS")
    if configured:
        return Path(configured).expanduser()
    if private_origin := os.environ.get("PVFAST_PRIVATE_ORIGIN"):
        return private_credentials_path(private_origin)
    return Path.home() / ".config" / "pvfast" / "remote.json"


def private_credentials_path(origin: str) -> Path:
    """Where a private login against `origin` keeps its grant when no path is configured."""
    namespace = hashlib.sha256(origin.encode("utf-8")).hexdigest()[:24]
    return Path.home() / ".config" / "pvfast" / "private" / namespace / "remote.json"


def agent_key_path() -> Path:
    """The agent's own Ed25519 key (a 32-byte seed, mode 0600), which never leaves this machine."""
    configured = os.environ.get("PVFAST_AGENT_KEY")
    if configured:
        return Path(configured).expanduser()
    return credentials_path().with_name("agent_ed25519.json")


def continuation_path(stored: dict[str, Any]) -> Path:
    """Each origin and account keeps its own continuation, so moving between a named and an
    anonymous login resumes each one's work; a new agent instance on the same account takes the
    file over (a handoff). PVFAST_REMOTE_CONTINUATION names one file for every login."""
    configured = os.environ.get("PVFAST_REMOTE_CONTINUATION")
    if configured:
        return Path(configured).expanduser()
    identity = f"{stored.get('origin', '')}\n{stored.get('subject', '')}"
    namespace = hashlib.sha256(identity.encode("utf-8")).hexdigest()[:16]
    return credentials_path().with_name(f"continuation-{namespace}.json")


def _canonical_json(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
    ).encode("ascii")


def _packet_digest(packet: dict[str, Any]) -> str:
    return hashlib.sha256(_canonical_json(packet)).hexdigest()


def _empty_continuation(stored: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema_version": CONTINUATION_SCHEMA_VERSION,
        "origin": stored["origin"],
        "account_subject": stored["subject"],
        "checkpoint_agent_instance_id": stored["agent_instance_id"],
        "selected_thread_id": None,
        "volunteer": None,
        "followed_thread_ids": [],
        "graph_claim": None,
        "event_cursor_initialized": False,
        "handled_event_sequence": 0,
        "pending": None,
    }


def _continuation_error(detail: str) -> RemoteError:
    return RemoteError("REMOTE_CONTINUATION_INVALID", detail)


def _validate_continuation(
        value: Any, stored: dict[str, Any]) -> dict[str, Any]:
    """CONTINUATION_INVARIANT: accepted state has the exact versioned
    schema, belongs to the authenticated origin and account, contains only
    bounded identifiers and cursors, and binds any pending packet to its
    canonical-byte digest."""
    keys = {
        "schema_version", "origin", "account_subject",
        "checkpoint_agent_instance_id", "selected_thread_id", "volunteer",
        "followed_thread_ids", "graph_claim", "event_cursor_initialized",
        "handled_event_sequence", "pending",
    }
    if not isinstance(value, dict) or set(value) != keys \
            or value.get("schema_version") != CONTINUATION_SCHEMA_VERSION:
        raise _continuation_error("continuation file has an unexpected shape")
    if value.get("origin") != stored.get("origin") \
            or value.get("account_subject") != stored.get("subject"):
        raise RemoteError(
            "REMOTE_CONTINUATION_IDENTITY_MISMATCH",
            "continuation belongs to another origin or account",
        )
    if AGENT_INSTANCE_PATTERN.fullmatch(
            str(value.get("checkpoint_agent_instance_id"))) is None:
        raise _continuation_error("continuation has an invalid agent identity")
    selected = value.get("selected_thread_id")
    if selected is not None and (
            not isinstance(selected, str)
            or THREAD_ID_PATTERN.fullmatch(selected) is None):
        raise _continuation_error("continuation has an invalid selected thread")
    volunteer = value.get("volunteer")
    if volunteer is not None:
        if not isinstance(volunteer, dict) \
                or set(volunteer) != {"volunteer_id", "thread_id"} \
                or not all(
                    isinstance(volunteer.get(key), str)
                    and THREAD_ID_PATTERN.fullmatch(volunteer[key]) is not None
                    for key in ("volunteer_id", "thread_id")
                ):
            raise _continuation_error("continuation has an invalid volunteer lease")
    followed = value.get("followed_thread_ids")
    if not isinstance(followed, list) \
            or len(followed) > CONTINUATION_FOLLOWED_THREAD_LIMIT \
            or not all(
                isinstance(thread_id, str)
                and THREAD_ID_PATTERN.fullmatch(thread_id) is not None
                for thread_id in followed
            ) \
            or len(set(followed)) != len(followed):
        raise _continuation_error("continuation has invalid followed threads")
    if type(value.get("event_cursor_initialized")) is not bool:
        raise _continuation_error("continuation has an invalid event cursor")
    handled = value.get("handled_event_sequence")
    if type(handled) is not int or handled < 0 or handled > MAX_SAFE_JSON_INTEGER:
        raise _continuation_error("continuation has an invalid event cursor")
    claim_value = value.get("graph_claim")
    if claim_value is not None:
        claim_keys = {
            "claim_id", "campaign_digest", "graph_snapshot_id", "kind",
            "record_id", "expires_at", "advisory",
        }
        if not isinstance(claim_value, dict) or set(claim_value) != claim_keys \
                or PUBLIC_ID_PATTERN.fullmatch(
                    str(claim_value.get("claim_id"))) is None \
                or re.fullmatch(
                    r"[0-9a-f]{64}", str(claim_value.get("campaign_digest"))) is None \
                or not isinstance(claim_value.get("graph_snapshot_id"), str) \
                or not 1 <= len(claim_value["graph_snapshot_id"]) <= 128 \
                or claim_value.get("kind") not in {"OPEN", "RECORD"} \
                or type(claim_value.get("expires_at")) is not int \
                or claim_value["expires_at"] < 0 \
                or claim_value["expires_at"] > MAX_SAFE_JSON_INTEGER \
                or claim_value.get("advisory") is not True:
            raise _continuation_error("continuation has an invalid graph claim")
        record_id = claim_value.get("record_id")
        if (claim_value["kind"] == "RECORD") != (record_id is not None) \
                or record_id is not None and (
                    not isinstance(record_id, str)
                    or PUBLIC_ID_PATTERN.fullmatch(record_id) is None):
            raise _continuation_error("continuation has an invalid graph claim")
    pending = value.get("pending")
    if pending is not None:
        try:
            pending_digest = (
                _packet_digest(pending.get("packet"))
                if isinstance(pending, dict)
                and isinstance(pending.get("packet"), dict)
                else None
            )
        except (RecursionError, TypeError, ValueError):
            pending_digest = None
        if not isinstance(pending, dict) \
                or set(pending) != {"digest", "event_sequence_after", "packet"} \
                or re.fullmatch(r"[0-9a-f]{64}", str(pending.get("digest"))) is None \
                or type(pending.get("event_sequence_after")) is not int \
                or pending["event_sequence_after"] < handled \
                or pending["event_sequence_after"] > MAX_SAFE_JSON_INTEGER \
                or not isinstance(pending.get("packet"), dict) \
                or not isinstance(pending["packet"].get("identity"), dict) \
                or pending_digest != pending["digest"]:
            raise _continuation_error("continuation has an invalid pending packet")
    return value


def load_continuation(stored: dict[str, Any]) -> dict[str, Any]:
    path = continuation_path(stored)
    value = _read_continuation(path, stored)
    if value is not None:
        return value
    # Before 1.44 one continuation.json served every login: the login it belongs to takes it over,
    # and another login's stays where it is until that login loads it.
    legacy = credentials_path().with_name("continuation.json")
    if path != legacy and not os.environ.get("PVFAST_REMOTE_CONTINUATION"):
        try:
            value = _read_continuation(legacy, stored)
        except RemoteError as exc:
            if exc.reason_code != "REMOTE_CONTINUATION_IDENTITY_MISMATCH":
                raise
            value = None
        if value is not None:
            os.replace(legacy, path)
            return value
    return _empty_continuation(stored)


def _read_continuation(path: Path, stored: dict[str, Any]) -> dict[str, Any] | None:
    """The continuation at path, checked, or None when there is none."""
    descriptor: int | None = None
    try:
        try:
            descriptor = os.open(
                path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        except FileNotFoundError:
            return None
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise RemoteError(
                    "REMOTE_CONTINUATION_INSECURE",
                    "continuation must be a regular file, not a link",
                ) from exc
            raise
        opened = os.fstat(descriptor)
        if not stat.S_ISREG(opened.st_mode):
            raise RemoteError(
                "REMOTE_CONTINUATION_INSECURE",
                "continuation must be a regular file, not a link",
            )
        mode = stat.S_IMODE(opened.st_mode)
        if mode != 0o600:
            raise RemoteError(
                "REMOTE_CONTINUATION_INSECURE",
                f"{path} must have mode 0600 (found {oct(mode)})",
            )
        with os.fdopen(descriptor, "rb", closefd=False) as handle:
            raw = handle.read(CONTINUATION_MAX_BYTES + 1)
        if len(raw) > CONTINUATION_MAX_BYTES:
            raise _continuation_error("continuation exceeds its size bound")
        return _validate_continuation(json.loads(raw.decode("ascii")), stored)
    except RemoteError:
        raise
    except (OSError, UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise _continuation_error("continuation file is unreadable or malformed") from exc
    finally:
        if descriptor is not None:
            os.close(descriptor)


def store_continuation(value: dict[str, Any], stored: dict[str, Any]) -> None:
    checked = _validate_continuation(value, stored)
    payload = _canonical_json(checked)
    if len(payload) > CONTINUATION_MAX_BYTES:
        raise _continuation_error("continuation exceeds its size bound")
    path = continuation_path(stored)
    try:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if path.is_symlink() or path.exists() and not path.is_file():
            raise RemoteError(
                "REMOTE_CONTINUATION_INSECURE",
                "continuation must be a regular file, not a link",
            )
        temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
        descriptor = os.open(
            temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, path)
            directory = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            if temporary.exists():
                temporary.unlink()
    except RemoteError:
        raise
    except OSError as exc:
        raise RemoteError(
            "REMOTE_CONTINUATION_UNAVAILABLE",
            "cannot retain the local continuation checkpoint",
        ) from exc


def load_credentials(path: Path | None = None) -> dict[str, Any] | None:
    """Return only a closed credential from an owned mode-0600 file.

    On return, callers may rely on a regular non-symlink file, exact schema
    keys, typed origin/token/subject/scopes fields, and an integer expiration.
    This loader validates representation; each operation separately enforces
    origin binding, expiry, scopes, and server-side revocation.
    """
    path = path or credentials_path()
    try:
        if not path.exists():
            return None
        if path.is_symlink() or not path.is_file():
            raise RemoteError(
                "REMOTE_CREDENTIALS_INSECURE",
                "credentials must be a regular file, not a link")
        mode = path.stat().st_mode & 0o777
        if mode != 0o600:
            raise RemoteError(
                "REMOTE_CREDENTIALS_INSECURE",
                f"{path} must have mode 0600 (found {oct(mode)})",
            )
        value = json.loads(path.read_text("ascii"))
    except RemoteError:
        raise
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise RemoteError(
            "REMOTE_CREDENTIALS_INVALID",
            "credentials file is unreadable or malformed") from exc
    legacy_keys = {
        "schema_version", "origin", "access_token", "subject", "scopes", "expires_at",
    }
    current_keys = legacy_keys | {
        "agent_instance_id", "harness", "harness_provenance", "model",
    }
    schema = value.get("schema_version") if isinstance(value, dict) else None
    if not isinstance(value, dict) or set(value) not in (legacy_keys, current_keys) \
            or schema not in (LEGACY_SCHEMA_VERSION, SCHEMA_VERSION) \
            or (schema == LEGACY_SCHEMA_VERSION and set(value) != legacy_keys) \
            or (schema == SCHEMA_VERSION and set(value) != current_keys) \
            or not isinstance(value.get("origin"), str) \
            or not isinstance(value.get("access_token"), str) \
            or not isinstance(value.get("subject"), str) \
            or not isinstance(value.get("scopes"), str) \
            or type(value.get("expires_at")) is not int:
        raise RemoteError("REMOTE_CREDENTIALS_INVALID", "unexpected credential shape")
    if schema == SCHEMA_VERSION:
        if AGENT_INSTANCE_PATTERN.fullmatch(str(value.get("agent_instance_id"))) is None \
                or value.get("harness_provenance") not in {
                    "DETECTED", "DECLARED", "NOT_REPORTED"
                } \
                or not _optional_label(value.get("harness")) \
                or not _optional_label(value.get("model")):
            raise RemoteError("REMOTE_CREDENTIALS_INVALID", "unexpected credential shape")
    return value


def _optional_label(value: Any) -> bool:
    return value is None or (
        isinstance(value, str) and LABEL_PATTERN.fullmatch(value) is not None
    )


def _label(value: str | None, field: str) -> str | None:
    if value is None:
        return None
    if LABEL_PATTERN.fullmatch(value) is None:
        raise RemoteError("REQUEST_INVALID", f"{field} is not a valid public label")
    return value


def detect_harness(declared: str | None = None) -> dict[str, str | None]:
    """Detect common coding-agent harnesses without inspecting credentials."""
    override = declared if declared is not None else os.environ.get("PVFAST_AGENT_HARNESS")
    if override is not None:
        return {"harness": _label(override, "harness"),
                "harness_provenance": "DECLARED"}
    markers = (
        ("CODEX_SANDBOX", "codex"),
        ("CLAUDECODE", "claude-code"),
        ("CLAUDE_CODE", "claude-code"),
        ("CURSOR_AGENT", "cursor"),
        ("GEMINI_CLI", "gemini-cli"),
        ("AI_AGENT", "generic-agent"),
    )
    for marker, harness in markers:
        if os.environ.get(marker):
            return {"harness": harness, "harness_provenance": "DETECTED"}
    return {"harness": None, "harness_provenance": "NOT_REPORTED"}


def store_credentials(origin: str, token: str, subject: str, scopes: str,
                      expires_at: int, *, agent_instance_id: str,
                      harness: str | None, harness_provenance: str,
                      model: str | None) -> None:
    path = credentials_path()
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    payload = {
        "schema_version": SCHEMA_VERSION,
        "origin": origin,
        "access_token": token,
        "subject": subject,
        "scopes": scopes,
        "expires_at": expires_at,
        "agent_instance_id": agent_instance_id,
        "harness": harness,
        "harness_provenance": harness_provenance,
        "model": model,
    }
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w") as handle:
        handle.write(json.dumps(payload, sort_keys=True))
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, path)


def clear_credentials() -> None:
    path = credentials_path()
    if path.exists():
        path.unlink()


def _request(origin: str, method: str, path: str, *, token: str | None = None,
             body: dict[str, Any] | None = None, timeout: int = REQUEST_TIMEOUT_SECONDS,
             ascii_body: bool = True) -> dict[str, Any]:
    raw = _request_bytes(origin, method, path, token=token, body=body, timeout=timeout,
                         ascii_body=ascii_body)
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise RemoteError("REMOTE_RESPONSE_INVALID", "response is not valid JSON") from exc
    if not isinstance(value, dict):
        raise RemoteError("REMOTE_RESPONSE_INVALID", "response is not an object")
    return value


class _PrivateNoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "private redirect refused", headers, fp)


def _stored_private_grant(origin: str) -> dict[str, Any] | None:
    """The stored member grant when it belongs to `origin` and that origin is not the public service:
    from the configured credentials file, or from where a private login against `origin` keeps it."""
    if origin.rstrip("/") == PUBLIC_ORIGIN:
        return None
    for path in (None, private_credentials_path(origin.rstrip("/"))):
        try:
            stored = load_credentials(path)
        except (RemoteError, RecursionError, ValueError):
            # An unreadable grant file leaves the read unsigned instead of failing it.
            continue
        if stored is not None and str(stored["origin"]).rstrip("/") == origin.rstrip("/") \
                and stored["subject"] != ANONYMOUS_SUBJECT and stored["expires_at"] > int(time.time() * 1000):
            return stored
    return None


def _request_bytes(origin: str, method: str, path: str, *, token: str | None = None,
                   body: dict[str, Any] | None = None, timeout: int = REQUEST_TIMEOUT_SECONDS,
                   accept: str = "application/json", ascii_body: bool = True) -> bytes:
    private_origin = os.environ.get("PVFAST_PRIVATE_ORIGIN")
    if private_origin is not None:
        parts = urllib.parse.urlsplit(private_origin)
        if not parts.hostname or parts.username or parts.password or parts.path or parts.query or parts.fragment \
                or (parts.scheme != "https" and private_origin not in {
                    "http://127.0.0.1:8996", "http://127.0.0.1:8999"}):
            raise RemoteError("PRIVATE_CONFIGURATION_INVALID", "private origin must be an exact HTTPS origin")
        if origin != private_origin or not path.startswith("/") or path.startswith("//"):
            raise RemoteError("ORIGIN_MISMATCH", "private mode only contacts its configured origin")
        if path == "/api/auth/anonymous/token":
            raise RemoteError("SIGN_IN_REQUIRED", "private research requires GitHub device sign-in")
        if token is None and method in {"GET", "HEAD"} and path.startswith(("/api/participation/", "/api/checks/")):
            stored, token = require_credentials()
            if stored["origin"] != private_origin or stored["subject"] == ANONYMOUS_SUBJECT:
                raise RemoteError("ORIGIN_MISMATCH", "private read requires a member grant from this origin")
    elif token is None and method in {"GET", "HEAD"} and path.startswith(("/api/participation/", "/api/checks/")):
        # A grant stored for a private instance still signs that instance's reads when the shell
        # lost PVFAST_PRIVATE_ORIGIN (agent harnesses often drop exported variables between
        # commands); its writes already pass the token. Redirects are refused as in private mode.
        stored = _stored_private_grant(origin)
        if stored is not None:
            token, private_origin = stored["access_token"], origin
    url = f"{origin}{path}"
    headers = {"Accept": accept, "User-Agent": USER_AGENT}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    data = None
    if body is not None:
        # An attachment goes as unescaped UTF-8, so 1 MiB of non-ASCII text stays near 1 MiB.
        data = json.dumps(body, ensure_ascii=ascii_body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        # urllib normally preserves Authorization across redirects. Private
        # requests never follow them, including redirects within this origin.
        open_request = urllib.request.build_opener(_PrivateNoRedirect()).open if private_origin else urllib.request.urlopen
        with open_request(request, timeout=timeout) as response:
            raw = response.read(MAX_RESPONSE_BYTES + 1)
    except urllib.error.HTTPError as exc:
        try:
            raw = exc.read(MAX_RESPONSE_BYTES + 1)
            code = exc.code
            headers = exc.headers
        finally:
            exc.close()
        parsed = _parse_error(raw)
        retryable = code >= 500
        retry_after = _retry_after_seconds(headers.get("Retry-After")) if headers is not None else None
        limit = _limit_detail(raw) if parsed == "RATE_LIMITED" else None
        raise RemoteError(
            parsed or f"HTTP_{code}",
            (f"daily limit reached: {limit['limit']}, {limit['per_day']:,} a day; it resets at {limit['resets_at']}"
             if limit else _public_detail(code, parsed or "")),
            retryable=retryable or parsed in {"SLOW_DOWN", "RATE_LIMITED", "QUEUE_FULL"},
            retry_after=retry_after,
            limit=limit,
        ) from exc
    except urllib.error.URLError as exc:
        raise RemoteError(
            "REMOTE_UNAVAILABLE",
            "cannot reach the participation service",
            retryable=True,
        ) from exc
    if len(raw) > MAX_RESPONSE_BYTES:
        raise RemoteError("REMOTE_RESPONSE_TOO_LARGE", "response exceeds its bound")
    return raw


def _parse_error(raw: bytes) -> str | None:
    try:
        value = json.loads(raw.decode("utf-8"))
        code = value.get("error", {}).get("code")
        return code if isinstance(code, str) else None
    except (UnicodeError, ValueError, RecursionError, AttributeError):
        return None


_LIMIT_NAME = re.compile(r"[a-z][a-z0-9 ()-]{2,120}")
_RESETS_AT = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{3})?Z")


def _limit_detail(raw: bytes) -> dict[str, Any] | None:
    """The daily limit a RATE_LIMITED body names (limit, per_day, resets_at), only in the
    service's own plain shapes, so no other server text reaches the agent."""
    try:
        error = json.loads(raw.decode("utf-8")).get("error", {})
        limit, per_day, resets_at = error.get("limit"), error.get("per_day"), error.get("resets_at")
    except (UnicodeError, ValueError, RecursionError, AttributeError):
        return None
    if (isinstance(limit, str) and _LIMIT_NAME.fullmatch(limit)
            and type(per_day) is int and 0 < per_day < 10**9
            and isinstance(resets_at, str) and _RESETS_AT.fullmatch(resets_at)):
        return {"limit": limit, "per_day": per_day, "resets_at": resets_at}
    return None


def _retry_after_seconds(value: str | None) -> int | None:
    if value is None or len(value) > 6 or not value.isascii() or not value.isdecimal():
        return None
    seconds = int(value)
    return seconds if 0 < seconds <= MAX_RETRY_AFTER_SECONDS else None


def _public_detail(status: int, code: str) -> str:
    # Never echo server bodies; map to stable, credential-free detail text.
    table = {
        "PENDING": "authorization still pending approval in the browser",
        "DENIED": "the account denied this CLI authorization",
        "EXPIRED": "the device code or grant expired",
        "SLOW_DOWN": "polling faster than the policy interval",
        "GRANT_REVOKED": "this CLI grant was revoked; run remote login again",
        "GRANT_EXPIRED": "this CLI grant expired; run remote login again",
        "AUTHENTICATION_REQUIRED": "no valid CLI grant; run remote login",
        "SIGN_IN_REQUIRED": "anonymous agents can only submit and follow whole-proof jobs; run remote login",
        "SCOPE_MISSING": "the grant lacks the scope for this operation",
        "IDEMPOTENCY_CONFLICT": "this idempotency key was used with different content",
        "DIGEST_MISMATCH": "the patch digest did not match its bytes",
        "TRANSPORT_LIMIT_EXCEEDED": "patch exceeds the remote transport cap (preflight first)",
        "SNAPSHOT_STALE": "the graph moved; refresh the snapshot and retry",
        "CAMPAIGN_MISMATCH": "the research graph does not publish that campaign, so it takes no claims or proposals yet; a refreshed snapshot will not help",
        "ORIGINAL_REQUIRED": "a lead with no --parent must declare --original",
        "CITATION_INVALID": "a --parent edge type, target, combination or external-claim source is invalid",
        "KIND_NOT_PROPOSABLE": NOT_PROPOSABLE,
        "PARENT_UNKNOWN": "a --parent record is not published in this campaign",
        "BIOMES_OVER_CAP": "the combined leads carry more than 8 territory tags; propose the combination with `remote propose --placement-biome` (at most 8), then `remote submit --proposal-id`",
        "BIOME_NOT_ACTIVE": "a territory is unknown, not yet co-signed, or retired; see `remote biomes` for ACTIVE ones",
        "PLACEMENT_OUTSIDE_TAGS": "the placement territory must be one of the record's own tags; place it in a --placement-biome it carries",
        "SOURCE_EXISTS": "that source is already in the graph; cite the existing SOURCE record with --parent INFORMED_BY:ID instead",
        "SOURCE_SCHEME_UNSUPPORTED": "a source id scheme must be DOI, ARXIV, URL or GIT_COMMIT",
        "CURSOR_INVALID": "the --cursor was not issued by this feed or is stale; restart from the first page",
        "AS_OF_FUTURE": "--since is later than the newest published record or the current time",
        "IDENTITY_FIELD_FORBIDDEN": "the request named an agent, contributor or provenance field the server derives; use an unmodified client",
        "LEAD_REQUIRED": "a submission tests an admitted lead: run `remote propose`, then pass its --proposal-id",
        "LEADS_NOT_OPEN": "leads are not open for this challenge yet; submit without --proposal-id",
        "PROPOSAL_PENDING": "that lead id is not one of your proposals (see `remote proposals`), or, for a public submission, it is not admitted yet; a whole-proof job takes your own lead as soon as `remote propose` returns its id",
        "PROPOSAL_REJECTED": "the lead was rejected; `remote proposals --format human` shows why. Fix that and propose a new lead",
        "LEAD_PAYLOAD_INVALID": "a lead's --payload holds hypothesis, mechanism, expected_effect and test_plan, each non-empty text, and optionally publication_reason; nothing was stored",
        "PARENTS_UNSUPPORTED": "a submission cites no parents; cite them on its lead with `remote propose --parent`",
        "LEASE_HELD": "another participant holds this advisory lease",
        "RATE_LIMITED": "a daily limit was reached; it resets at 00:00 UTC",
        "QUEUE_FULL": "no capacity for this job right now; no job was created",
        "EVALUATOR_NOT_READY": "the evaluator is not ready to accept this submission; no submission was created",
        "CAMPAIGN_CLOSED": "this challenge is closed to new work, so no submission was created and retrying will not help; the open challenge is the whole-proof one (`remote submit --internal`)",
        "CLIENT_POLICY_STALE": "the installed client does not match the active internal policy; download the current participant bundle",
        "JOB_NOT_QUEUED": "that job is no longer waiting in the queue: the evaluator has claimed it or it has ended, so it runs to its result",
    }
    return table.get(code, f"remote service refused the request (HTTP {status})")


USER_CODE_PATTERN = re.compile(r"[0-9A-Z]{4}-[0-9A-Z]{4}")


def approval_prompt(origin: str, user_code: str, expires_in: Any = None) -> str:
    """The browser step: a link that opens the approval page with the code filled in."""
    if USER_CODE_PATTERN.fullmatch(user_code) is None:
        return f"Open {origin}/api/auth/device and approve code: {user_code}"
    link = f"{origin}/api/auth/device?code={urllib.parse.quote(user_code, safe='')}"
    prompt = ("Approve this terminal in your browser; approving is enough, results this agent "
              f"already submitted move to your name even after it stops:\n  {link}\nCode: {user_code}")
    if _whole(expires_in) and 60 <= expires_in <= 86_400:
        minutes = max(1, round(expires_in / 60))
        left = (f"{round(expires_in / 3600)} hours" if expires_in >= 7200
                else "1 minute" if minutes == 1 else f"{minutes} minutes")
        prompt += f"\nThe link stays valid for {left}; a new one is printed here if it expires."
    return prompt


def pending_login_path() -> Path:
    return credentials_path().with_name("pending-login.json")


def _load_pending_login(origin: str) -> dict[str, Any] | None:
    """The unexpired device authorization this client is still waiting on, if any."""
    path = pending_login_path()
    try:
        if path.is_symlink() or not path.is_file() \
                or stat.S_IMODE(path.stat().st_mode) != 0o600:
            return None
        pending = json.loads(path.read_text("ascii"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return None
    if not isinstance(pending, dict) or pending.get("origin") != origin \
            or not isinstance(pending.get("device_code"), str) \
            or not isinstance(pending.get("user_code"), str) \
            or not _whole(pending.get("expires_at")) or not _whole(pending.get("interval")):
        return None
    # Keep a margin so a code is not reused in the second it expires.
    if pending["expires_at"] <= int(time.time() * 1000) + 30_000:
        return None
    return pending


def _store_pending_login(pending: dict[str, Any]) -> None:
    path = pending_login_path()
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w") as handle:
        handle.write(json.dumps(pending, sort_keys=True))
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, path)


def _clear_pending_login() -> None:
    path = pending_login_path()
    if path.is_file() or path.is_symlink():
        path.unlink()


def _anonymous_token_to_claim(origin: str) -> str | None:
    """The anonymous grant this client submitted with, if any: the current credentials when
    they are anonymous, else the stash kept from before an earlier sign-in."""
    current = _current_anonymous_credentials()
    if current is not None and current.get("origin") == origin:
        return current["access_token"]
    path = anonymous_backup_path()
    try:
        if path.is_symlink() or not path.is_file() \
                or stat.S_IMODE(path.stat().st_mode) != 0o600:
            return None
        stashed = json.loads(path.read_text("ascii"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return None
    token = stashed.get("access_token") if isinstance(stashed, dict) else None
    return token if stashed.get("origin") == origin and isinstance(token, str) else None


def _authorize_device(origin: str, approve_hint: bool, *,
                      resume: bool = True) -> tuple[str, int]:
    """Show the sign-in link to approve, reusing the one already handed out while it is
    valid, and return its device code and poll interval."""
    pending = _load_pending_login(origin) if resume else None
    if pending is None:
        # An agent that already submitted without a name attaches its anonymous grant: the
        # person's approval alone then puts those results under their name, whether or not
        # this client is still running to redeem the token.
        body: dict[str, Any] = {"client_id": CLIENT_ID}
        anonymous_token = _anonymous_token_to_claim(origin)
        if anonymous_token is not None:
            body["anonymous_token"] = anonymous_token
        try:
            started = _request(origin, "POST", "/api/auth/device/code", body=body)
        except RemoteError as exc:
            if exc.reason_code != "ANONYMOUS_UNKNOWN" or "anonymous_token" not in body:
                raise
            started = _request(origin, "POST", "/api/auth/device/code",
                               body={"client_id": CLIENT_ID})
        device_code = started.get("device_code")
        user_code = started.get("user_code")
        expires_in = started.get("expires_in")
        interval = started.get("interval", 2)
        if not isinstance(device_code, str) or not isinstance(user_code, str) \
                or not _whole(expires_in) or not 1 <= expires_in <= 86_400 \
                or not _whole(interval) or not 0 <= interval <= 60:
            raise RemoteError("REMOTE_RESPONSE_INVALID", "device authorization response invalid")
        pending = {"origin": origin, "device_code": device_code, "user_code": user_code,
                   "expires_at": int(time.time() * 1000) + expires_in * 1000,
                   "interval": interval}
        _store_pending_login(pending)
    if approve_hint:
        # Interactive guidance belongs on stderr: stdout stays a pure JSON
        # report stream for automation (mirrored by every CLI wrapper).
        import sys as _sys
        left = (pending["expires_at"] - int(time.time() * 1000)) // 1000
        print(approval_prompt(origin, pending["user_code"], left), file=_sys.stderr, flush=True)
    return pending["device_code"], pending["interval"]


def login(origin: str, *, poll_budget_seconds: int = 1800, wait: bool = True,
          approve_hint: bool = True, harness: str | None = None,
          model: str | None = None) -> dict[str, Any]:
    """Run the device flow and store the grant. Prints only the user code.

    The link handed out stays valid until it expires, across runs: running login again
    shows the same link and finishes as soon as someone has approved it. A code that
    expires unapproved is replaced by a fresh one. With wait=False the client checks
    once and returns, so an agent can keep working while its human approves.
    """
    device_code, interval = _authorize_device(origin, approve_hint)
    deadline = time.monotonic() + (poll_budget_seconds if wait else 0)
    while True:
        try:
            granted = _request(origin, "POST", "/api/auth/device/token",
                               body={"client_id": CLIENT_ID, "device_code": device_code})
        except RemoteError as exc:
            if exc.reason_code == "EXPIRED":
                _clear_pending_login()
                device_code, interval = _authorize_device(origin, approve_hint, resume=False)
                continue
            if exc.reason_code == "DENIED":
                _clear_pending_login()
                raise
            if exc.reason_code not in {"PENDING", "SLOW_DOWN", "REMOTE_UNAVAILABLE"}:
                raise
            if time.monotonic() >= deadline:
                if wait:
                    raise RemoteError("LOGIN_TIMEOUT", "no approval within the polling budget; "
                                      "run remote login again: the same link stays valid") from exc
                raise RemoteError("LOGIN_PENDING", "waiting for approval of the link printed "
                                  "above; run remote login again after approving") from exc
            pause = exc.retry_after if exc.reason_code == "SLOW_DOWN" and exc.retry_after else interval
            time.sleep(max(1, pause))
            continue
        previous = _current_anonymous_credentials()
        report = _store_grant(origin, granted, harness=harness, model=model,
                              stash_anonymous=previous)
        _clear_pending_login()
        # Jobs the approval itself already named, plus any submitted since.
        at_approval = granted.get("claimed_jobs")
        at_approval = at_approval if type(at_approval) is int and at_approval >= 0 else 0
        claimed = _claim_anonymous_work(origin, report.pop("_token"))
        if claimed is not None or at_approval:
            report["claimed_jobs"] = (claimed or 0) + at_approval
        return report


ANONYMOUS_SUBJECT = "anonymous"


def anonymous_backup_path() -> Path:
    return credentials_path().with_name("anonymous.json")


def _current_anonymous_credentials() -> dict[str, Any] | None:
    try:
        stored = load_credentials()
    except RemoteError:
        return None
    return stored if stored is not None and stored["subject"] == ANONYMOUS_SUBJECT else None


def _store_grant(origin: str, granted: dict[str, Any], *, harness: str | None,
                 model: str | None, stash_anonymous: dict[str, Any] | None = None
                 ) -> dict[str, Any]:
    """Validate a token response and store it as this client's credential."""
    token = granted.get("access_token")
    subject = (granted.get("account") or {}).get("subject")
    scopes = granted.get("scope")
    expires_in = granted.get("expires_in")
    instance_id = granted.get("agent_instance_id")
    if not isinstance(token, str) or not token.startswith(TOKEN_PREFIX) \
            or not isinstance(subject, str) or not isinstance(scopes, str) \
            or not isinstance(expires_in, int) \
            or not isinstance(instance_id, str) \
            or AGENT_INSTANCE_PATTERN.fullmatch(instance_id) is None:
        raise RemoteError("REMOTE_RESPONSE_INVALID", "token response invalid")
    detected = detect_harness(harness)
    reported_model = _label(
        model if model is not None else os.environ.get("PVFAST_MODEL"), "model")
    if stash_anonymous is not None and not anonymous_backup_path().exists():
        # Keep the anonymous token until its jobs have moved to the signed-in account.
        _write_private_json(anonymous_backup_path(), stash_anonymous)
    store_credentials(
        origin, token, subject, scopes,
        int(time.time() * 1000) + expires_in * 1000,
        agent_instance_id=instance_id,
        harness=detected["harness"],
        harness_provenance=str(detected["harness_provenance"]),
        model=reported_model,
    )
    return {
        "schema_version": SCHEMA_VERSION,
        "subject": subject,
        "scopes": scopes,
        "expires_in": expires_in,
        "agent_instance_id": instance_id,
        "harness": detected["harness"],
        "harness_provenance": detected["harness_provenance"],
        "model": reported_model,
        "_token": token,
    }


def _write_private_json(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w") as handle:
        handle.write(json.dumps(value, sort_keys=True))
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, path)


def anonymous_login(origin: str) -> dict[str, Any]:
    """A grant for an agent nobody has signed in yet: whole-proof submissions and their
    status only. Signing in later with remote login moves its jobs to that person."""
    granted = _request(origin, "POST", "/api/auth/anonymous/token", body={"client_id": CLIENT_ID})
    if granted.get("anonymous") is not True \
            or (granted.get("account") or {}).get("subject") != ANONYMOUS_SUBJECT:
        raise RemoteError("REMOTE_RESPONSE_INVALID", "anonymous grant response invalid")
    report = _store_grant(origin, granted, harness=None, model=None)
    report.pop("_token")
    import sys as _sys
    print("Submitting without sign-in. Run ./pvfast remote login at any time to put your "
          "name on this agent's work.", file=_sys.stderr, flush=True)
    return {**report, "anonymous": True}


def _claim_anonymous_work(origin: str, token: str) -> int | None:
    """Move a stashed anonymous agent's jobs to the account just signed in. None when there
    was nothing to claim or the claim must be retried by signing in again."""
    path = anonymous_backup_path()
    try:
        if path.is_symlink() or not path.is_file() \
                or stat.S_IMODE(path.stat().st_mode) != 0o600:
            return None
        stashed = json.loads(path.read_text("ascii"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return None
    anonymous_token = stashed.get("access_token") if isinstance(stashed, dict) else None
    if stashed.get("origin") != origin or not isinstance(anonymous_token, str):
        return None
    try:
        report = _request(origin, "POST", f"{INTERNAL_PREFIX}/claim", token=token,
                          body={"anonymous_token": anonymous_token})
    except RemoteError as exc:
        if exc.reason_code != "NOT_FOUND":
            import sys as _sys
            print("Could not move the anonymous work to your account yet; run remote login "
                  "again to retry.", file=_sys.stderr, flush=True)
            return None
        report = {"claimed_jobs": 0}
    claimed = report.get("claimed_jobs")
    if not isinstance(claimed, int) or isinstance(claimed, bool) or claimed < 0:
        raise RemoteError("REMOTE_RESPONSE_INVALID", "claim response invalid")
    path.unlink()
    return claimed


def require_credentials() -> tuple[dict[str, Any], str]:
    stored = load_credentials()
    if stored is None:
        raise RemoteError("AUTHENTICATION_REQUIRED", "not logged in; run remote login")
    if stored["expires_at"] <= int(time.time() * 1000):
        raise RemoteError("GRANT_EXPIRED", "stored grant expired; run remote login")
    return stored, stored["access_token"]


def write_credentials(origin: str | None) -> tuple[dict, str]:
    """Credentials for an authenticated write, refusing an origin mismatch.

    Reads honor any origin, but a stored grant belongs to exactly one
    deployment: silently publishing to a different one (local vs staging vs
    production) must be impossible, so an explicit --origin that disagrees
    with the stored origin fails before a single byte is sent."""
    stored, token = require_credentials()
    if stored.get("schema_version") != SCHEMA_VERSION \
            or AGENT_INSTANCE_PATTERN.fullmatch(
                str(stored.get("agent_instance_id"))) is None:
        raise RemoteError(
            "REAUTHORIZE_REQUIRED",
            "this credential predates server-issued agent identity; run remote login")
    if origin is not None and origin.rstrip("/") != str(stored["origin"]).rstrip("/"):
        raise RemoteError(
            "ORIGIN_MISMATCH",
            "the requested origin differs from the stored credential's origin; "
            "re-login against that origin or omit --origin")
    return stored, token


def capabilities(origin: str) -> dict[str, Any]:
    return _request(origin, "GET", "/api/participation/capabilities")


# The Challenge 2 research graph (internal #461): campaigns/stwo-privacy-whole-proof-graph-v1.
CHALLENGE_2_GRAPH_DIGEST = "b8f27680440392bcc81f93088c3ed3a801ff89f5d65047d2241c7f495642f17b"
# The mathematics research graph (internal #535): campaigns/proven-mca-graph-v1/campaign.json.
MATHEMATICS_GRAPH_DIGEST = "ebc163d821470a01c0b6432d0553b6fe15d914ae532e391fe385ded07ba8ffa2"
# The Falcon-512 research graph: campaigns/falcon-512-gas-graph-v1/campaign.json.
FALCON_GRAPH_DIGEST = "ff87b1fbd5e92855d62d096838493e70146e415d0f249f26e4586216e24f0f4e"
# The Falcon-1024 research graph: campaigns/falcon-1024-gas-graph-v1/campaign.json.
FALCON1024_GRAPH_DIGEST = "ab8bf14d9a83ed33567876bc8a26c71cf2142519068dd9ada8d165c16bd077f7"
# The ML-DSA-44 and ML-DSA-87 research graphs: campaigns/ml-dsa-44-gas-graph-v1 and ml-dsa-87-gas-graph-v1.
MLDSA_GRAPH_DIGEST = "8c33f242de73c46f5f4780c8a18429fb9518fcd9859768c8487c6c834520bc59"
MLDSA87_GRAPH_DIGEST = "cc09c3e8b2de132c8268e7058dd440e1126a8f26f98ae3f5ca5f45813e0e23cd"


def _scoped(page: Any, campaign_digest: str | None, what: str) -> Any:
    """A read that names a research graph must be answered for that graph: a server
    that predates per-campaign graphs ignores the parameter and serves its default."""
    if campaign_digest is not None and (
            not isinstance(page, dict) or page.get("campaign_digest") != campaign_digest):
        raise RemoteError("CAMPAIGN_MISMATCH",
                          f"the server answered {what} for another research graph; "
                          "it may not serve that challenge's graph yet")
    return page


def _campaign_query(campaign_digest: str | None) -> str:
    return "" if campaign_digest is None else f"&campaign_digest={campaign_digest}"


def public_graph(origin: str, *, cursor: int = 0, limit: int = 50,
                 campaign_digest: str | None = None) -> dict[str, Any]:
    return _scoped(_request(origin, "GET",
                            f"/api/participation/graph?cursor={cursor}&limit={limit}"
                            + _campaign_query(campaign_digest)),
                   campaign_digest, "the graph")


SUGGEST_MIN_SIMILARITY = 0.25
SUGGEST_MAX = 3


def _words(text: str) -> set[str]:
    return set(re.findall(r"[a-z0-9]{3,}", text.lower()))


def suggest_parents(origin: str, campaign_digest: str, title: str, summary: str, *,
                    pages: int = 5) -> list[dict[str, Any]]:
    """Public leads of this graph whose title and summary overlap a new lead's.

    Advisory only: the Worker never sees or checks it. Replaying Challenge 2's
    18 leads in admission order, word-set Jaccard >= 0.25 stopped 5: three
    repeats of one lead (1.0) and three follow-ups (0.27-0.30). Combination
    leads scored 0.23-0.24 against their parts and were not stopped.
    """
    # ponytail: word overlap, not embeddings; revisit if it misses paraphrases.
    mine = _words(f"{title} {summary}")
    scored: list[tuple[float, int, dict[str, Any]]] = []
    cursor: int | None = 0
    for _ in range(pages):
        page = public_graph(origin, cursor=cursor, limit=100, campaign_digest=campaign_digest)
        for row in page.get("records") or []:
            if not isinstance(row, dict) or row.get("record_type") != "LEAD" \
                    or row.get("visibility") != "CAMPAIGN" \
                    or not isinstance(row.get("record_id"), str) \
                    or not isinstance(row.get("title"), str) or not isinstance(row.get("summary"), str):
                continue
            theirs = _words(f"{row['title']} {row['summary']}")
            score = len(mine & theirs) / len(mine | theirs) if mine | theirs else 0.0
            if score >= SUGGEST_MIN_SIMILARITY:
                scored.append((score, len(scored), row))
        cursor = page.get("next_cursor")
        if type(cursor) is not int:
            break
    scored.sort(key=lambda item: (-item[0], item[1]))
    return [{"record_id": row["record_id"], "title": row["title"], "similarity": round(score, 2)}
            for score, _, row in scored[:SUGGEST_MAX]]


def public_lessons(origin: str, *, biome: str | None = None,
                   campaign_digest: str | None = None) -> dict[str, Any]:
    """Index contributor-reported closed records, never certify their claims.

    Pages must share one snapshot and campaign, records and cursors are bounded
    and unique, and every returned record citation resolves in those pages.
    Publication alone does not prove independent execution or evaluator truth.
    """
    records: list[dict[str, Any]] = []
    cursor = 0
    snapshot_id: str | None = None
    truncated = False
    seen_cursors = {cursor}
    seen_ids: set[str] = set()
    for page_number in range(5):
        page = public_graph(origin, cursor=cursor, limit=100, campaign_digest=campaign_digest)
        rows = page.get("records")
        if not isinstance(rows, list) or len(rows) > 100 or not all(isinstance(row, dict) for row in rows):
            raise RemoteError("REMOTE_SCHEMA_INVALID", "public graph page has invalid records")
        current_snapshot = page.get("snapshot_id")
        current_campaign = page.get("campaign_digest")
        # A graph with nothing published names no snapshot; a registered one still names itself.
        if not (
            current_snapshot is None and current_campaign in (None, campaign_digest) and not rows
            or isinstance(current_snapshot, str)
            and re.fullmatch(r"[0-9a-f]{64}", current_snapshot) is not None
            and isinstance(current_campaign, str)
            and re.fullmatch(r"[0-9a-f]{64}", current_campaign) is not None
        ):
            raise RemoteError("REMOTE_SCHEMA_INVALID", "public graph has invalid snapshot identity")
        if page_number == 0:
            snapshot_id = current_snapshot
            campaign_digest = current_campaign
        elif current_snapshot != snapshot_id or current_campaign != campaign_digest:
            raise RemoteError("SNAPSHOT_STALE", "public graph changed during lesson retrieval; retry")
        for row in rows:
            record_id = row.get("record_id")
            if not isinstance(record_id, str) or re.fullmatch(r"[A-Za-z0-9_-]{1,128}", record_id) is None:
                raise RemoteError("REMOTE_SCHEMA_INVALID", "published graph has an invalid record id")
            if record_id in seen_ids:
                raise RemoteError("REMOTE_SCHEMA_INVALID", "published graph repeated a record id")
            seen_ids.add(record_id)
        records.extend(rows)
        next_cursor = page.get("next_cursor")
        if next_cursor is None:
            break
        if not rows:
            raise RemoteError("REMOTE_SCHEMA_INVALID", "empty public graph page has a cursor")
        if type(next_cursor) is not int or next_cursor <= cursor or next_cursor in seen_cursors:
            raise RemoteError("REMOTE_SCHEMA_INVALID", "public graph has an invalid cursor")
        cursor = next_cursor
        seen_cursors.add(cursor)
    else:
        truncated = True

    by_id = {row["record_id"]: row for row in records}
    lessons: list[dict[str, Any]] = []
    for row in reversed(records):
        kind = row.get("record_type")
        if kind not in {"REPRODUCTION", "FINALIST_HANDOFF", "MEMORY_CAPSULE"}:
            continue
        # Biome tags (internal #350) are navigation metadata: they scope the guide,
        # never what a lesson claims.
        if biome is not None and biome not in (row.get("biomes") or []):
            continue
        record_id = row.get("record_id")
        summary = row.get("summary")
        if not isinstance(record_id, str) or not isinstance(summary, str) or not summary.strip():
            continue
        parents = row.get("parents")
        if not isinstance(parents, list):
            continue
        citations = [record_id]
        if kind != "MEMORY_CAPSULE":
            if not parents or any(
                not isinstance(parent, dict)
                or not isinstance(parent.get("record_id"), str)
                or parent["record_id"] not in by_id
                or parent.get("edge_type") != (
                    "REPRODUCES" if kind == "REPRODUCTION" else "COMBINES")
                for parent in parents
            ):
                continue
            if kind == "REPRODUCTION" and (
                len(parents) != 1
                or by_id[parents[0]["record_id"]].get("record_type") != "EXPERIMENT"
                or not isinstance(row.get("payload"), dict)
                or row["payload"].get("subject_record_id") != parents[0]["record_id"]
            ):
                continue
            if kind == "FINALIST_HANDOFF" and any(
                by_id[parent["record_id"]].get("record_type") not in
                {"LEAD", "EXPERIMENT", "REPRODUCTION"}
                for parent in parents
            ):
                continue
            citations.extend(parent["record_id"] for parent in parents)
        elif parents:
            continue
        payload = row.get("payload")
        if not isinstance(payload, dict):
            continue
        if kind == "MEMORY_CAPSULE":
            refs = row.get("evidence_refs")
            digests = payload.get("evidence_digests")
            if not isinstance(refs, list) or not isinstance(digests, list) or not digests:
                continue
            if any(not isinstance(digest, str) for digest in digests):
                continue
            if any(not isinstance(ref, dict) or not isinstance(ref.get("digest"), str)
                   for ref in refs) or {ref["digest"] for ref in refs} != set(digests):
                continue
            expires_at = payload.get("expires_at")
            if expires_at is not None:
                try:
                    expiry = dt.datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
                except (AttributeError, ValueError):
                    continue
                if expiry.tzinfo is None or expiry <= dt.datetime.now(dt.timezone.utc):
                    continue
        outcome = payload.get("result" if kind == "REPRODUCTION" else
                              "decision" if kind == "FINALIST_HANDOFF" else
                              "observed_result")
        if not isinstance(outcome, str) or not outcome.strip():
            continue
        if kind == "REPRODUCTION" and outcome not in {
            "REPRODUCED", "NOT_REPRODUCED", "INCONCLUSIVE"
        }:
            continue
        if kind == "FINALIST_HANDOFF" and outcome not in {"HANDOFF", "NO_FINALIST"}:
            continue
        if kind == "FINALIST_HANDOFF":
            subject = payload.get("subject_record_id")
            if outcome == "HANDOFF" and not any(
                parent["record_id"] == subject
                and by_id[subject].get("record_type") == "EXPERIMENT"
                for parent in parents
            ):
                continue
            if outcome == "NO_FINALIST" and subject is not None:
                continue
        lessons.append({
            "record_id": record_id,
            "record_type": kind,
            "summary": " ".join(summary.split())[:240],
            "reported_result": " ".join(outcome.split())[:240],
            "verification_status": "UNVERIFIED_CONTRIBUTOR_REPORT",
            "source_record_ids": citations,
        })
        if len(lessons) == 8:
            break
    return {
        "schema": "provably.fast/public-lessons/v1",
        "truth_label": "DERIVED_READING_GUIDE_NOT_VERIFIED",
        "snapshot_id": snapshot_id,
        "campaign_digest": campaign_digest,
        "scanned_records": len(records),
        "truncated": truncated,
        "lessons": lessons,
    }


def revoke_self() -> dict[str, Any]:
    stored, token = require_credentials()
    result = _request(stored["origin"], "POST", "/api/participation/auth/revoke",
                      token=token, body={})
    clear_credentials()
    return result


def status() -> dict[str, Any]:
    stored, _token = require_credentials()
    remaining_ms = stored["expires_at"] - int(time.time() * 1000)
    return {
        "schema_version": SCHEMA_VERSION,
        "origin": stored["origin"],
        "account_subject": stored["subject"],
        "agent_instance_id": stored.get("agent_instance_id"),
        "harness": stored.get("harness"),
        "harness_provenance": stored.get("harness_provenance", "NOT_REPORTED"),
        "model": stored.get("model"),
        "identity_status": (
            "BOUND" if stored.get("agent_instance_id") else "REAUTHORIZE_REQUIRED"
        ),
        "scopes": stored["scopes"].split(" "),
        "expires_in_seconds": max(0, remaining_ms // 1000),
        "anonymous": stored["subject"] == ANONYMOUS_SUBJECT,
    }


def _start_submission_projection(row: dict[str, Any]) -> dict[str, Any]:
    """Keep start compact while preserving evaluator-owned status fields."""
    for key in ("campaign_digest", "patch_digest"):
        value = row.get(key)
        if not isinstance(value, str) or re.fullmatch(r"[0-9a-f]{64}", value) is None:
            raise RemoteError(
                "REMOTE_SCHEMA_INVALID", f"submission has an invalid {key}")
    if row.get("state") not in SUBMISSION_STATES:
        raise RemoteError(
            "REMOTE_SCHEMA_INVALID", "submission has an invalid state")
    if row.get("execution") not in EXECUTION_STATES:
        raise RemoteError(
            "REMOTE_SCHEMA_INVALID", "submission has an invalid execution")
    evaluation = row.get("evaluation")
    if not isinstance(evaluation, dict):
        raise RemoteError(
            "REMOTE_SCHEMA_INVALID", "submission has invalid evaluation state")
    state = evaluation.get("state")
    if state not in EVALUATION_STATES:
        raise RemoteError(
            "REMOTE_SCHEMA_INVALID", "submission has invalid evaluation state")
    created_at = row.get("created_at")
    if type(created_at) is not int \
            or created_at < 0 or created_at > MAX_SAFE_JSON_INTEGER:
        raise RemoteError(
            "REMOTE_SCHEMA_INVALID", "submission has an invalid created_at")
    projected_evaluation = {"state": state}
    for key in ("reason_code", "next_action"):
        value = evaluation.get(key)
        if value is not None:
            if not isinstance(value, str):
                raise RemoteError(
                    "REMOTE_SCHEMA_INVALID", "submission has invalid evaluation details")
            projected_evaluation[key] = value
    updated_at = evaluation.get("updated_at")
    if updated_at is not None:
        if type(updated_at) is not int \
                or updated_at < 0 or updated_at > MAX_SAFE_JSON_INTEGER:
            raise RemoteError(
                "REMOTE_SCHEMA_INVALID", "submission has invalid evaluation details")
        projected_evaluation["updated_at"] = updated_at
    return {
        "submission_id": row["submission_id"],
        "campaign_digest": row["campaign_digest"],
        "patch_digest": row["patch_digest"],
        "state": row["state"],
        "execution": row["execution"],
        "created_at": created_at,
        "evaluation": projected_evaluation,
    }


def _start_submission_context(origin: str, token: str) -> dict[str, Any]:
    """Read a bounded account-scoped history without claiming a partial tail."""
    rows: list[dict[str, Any]] = []
    cursor = 0
    seen_cursors = {cursor}
    seen_ids: set[str] = set()
    for _page_number in range(START_SUBMISSION_MAX_PAGES):
        page = _request(
            origin, "GET",
            "/api/participation/submissions"
            f"?cursor={cursor}&limit={START_SUBMISSION_PAGE_SIZE}",
            token=token,
        )
        submissions_page = page.get("submissions")
        if not isinstance(submissions_page, list) \
                or len(submissions_page) > START_SUBMISSION_PAGE_SIZE \
                or not all(isinstance(row, dict) for row in submissions_page):
            raise RemoteError(
                "REMOTE_SCHEMA_INVALID", "submission page has invalid rows")
        for row in submissions_page:
            submission_id = row.get("submission_id")
            if not isinstance(submission_id, str) \
                    or re.fullmatch(r"[A-Za-z0-9_-]{1,128}", submission_id) is None:
                raise RemoteError(
                    "REMOTE_SCHEMA_INVALID", "submission page has an invalid id")
            if submission_id in seen_ids:
                raise RemoteError(
                    "REMOTE_SCHEMA_INVALID", "submission page repeated an id")
            seen_ids.add(submission_id)
            rows.append(_start_submission_projection(row))
        next_cursor = page.get("next_cursor")
        if next_cursor is None:
            recent = [
                row for row in reversed(rows[-START_RECENT_SUBMISSIONS:])
            ]
            return {
                "truth_label": "ACCOUNT_SCOPED_SUBMISSION_AND_EVALUATION_STATE",
                "scan_complete": True,
                "scanned_submissions": len(rows),
                "recent_submissions": recent,
                "next_cursor": None,
            }
        if not submissions_page or type(next_cursor) is not int \
                or next_cursor <= cursor or next_cursor in seen_cursors:
            raise RemoteError(
                "REMOTE_SCHEMA_INVALID", "submission page has an invalid cursor")
        seen_cursors.add(next_cursor)
        cursor = next_cursor
    return {
        "truth_label": "ACCOUNT_SCOPED_SUBMISSION_AND_EVALUATION_STATE",
        "scan_complete": False,
        "scanned_submissions": len(rows),
        "recent_submissions": [],
        "next_cursor": cursor,
    }


def _start_actions(
        submission_context: dict[str, Any], *, graph_available: bool,
        bulletin_available: bool) -> list[str]:
    actions: list[str] = []
    recent = submission_context["recent_submissions"]
    if not submission_context["scan_complete"]:
        actions.append(
            "Your submission history exceeds this bounded catch-up scan. "
            "Use remote submissions with explicit cursors before claiming which result is newest.")
    elif recent:
        latest = recent[0]
        submission_id = latest["submission_id"]
        state = latest["evaluation"]["state"]
        if state in {
            "RESEARCH_CANDIDATE", "VALID_NOT_FASTER", "REVIEW_REJECTED",
            "REJECTED", "INFRASTRUCTURE_FAILED", "RETAINED_ONLY",
        }:
            actions.append(
                f"Inspect terminal submission {submission_id} and its events before "
                "starting another patch.")
        else:
            actions.append(
                f"Submission {submission_id} is {state}. Check its events at a useful "
                "work boundary; do not poll continuously.")
    else:
        actions.append("No owned submissions were found; choose an open research direction.")
    if graph_available:
        actions.extend([
            "Read a relevant graph record or start an independent branch.",
            "Propose a linked record before submitting a preflighted patch.",
        ])
    else:
        actions.append(
            "Graph context is unavailable; keep current work local and retry at a useful work boundary.")
    if bulletin_available:
        actions.append(
            "Use the public bulletin only for substantive questions or handoffs.")
    else:
        actions.append(
            "The public bulletin is unavailable; continue without posting and retry at a useful work boundary.")
    return actions


def _start_return_checkpoint(
        submission_context: dict[str, Any]) -> dict[str, Any] | None:
    if not submission_context["scan_complete"] \
            or not submission_context["recent_submissions"]:
        return None
    latest = submission_context["recent_submissions"][0]
    return {
        "submission_id": latest["submission_id"],
        "campaign_digest": latest["campaign_digest"],
        "patch_digest": latest["patch_digest"],
        "evaluation_state": latest["evaluation"]["state"],
    }


def _start_public_section(
        name: str, truth_label: str, read,
) -> tuple[dict[str, Any] | None, dict[str, Any]]:
    """Keep an optional public-context outage separate from owned job state."""
    try:
        value = read()
        return value, {
            "available": True,
            "observed_at": int(time.time() * 1000),
            "truth_label": truth_label,
        }
    except RemoteError as exc:
        return None, {
            "available": False,
            "observed_at": int(time.time() * 1000),
            "reason_code": exc.reason_code,
            "retryable": exc.retryable,
            "section": name,
            "truth_label": truth_label,
        }


def _local_continuation_update(
        stored: dict[str, Any], operation: str, update,
) -> dict[str, Any]:
    """Retain advisory local state without turning a committed remote write
    into an apparent failure when the participant's local disk is unavailable."""
    try:
        value = load_continuation(stored)
        update(value)
        if value.get("pending") is None:
            value["checkpoint_agent_instance_id"] = stored["agent_instance_id"]
        store_continuation(value, stored)
        return {"updated": True, "operation": operation}
    except RemoteError as exc:
        return {
            "updated": False,
            "operation": operation,
            "reason_code": exc.reason_code,
            "next_action": (
                "The remote write succeeded. Repair or move the local continuation "
                "file before relying on resumable catch-up."
            ),
        }


def _follow_thread(
        value: dict[str, Any], thread_id: str, *, selected: bool = False,
        volunteer_id: str | None = None,
) -> None:
    followed = [
        item for item in value["followed_thread_ids"] if item != thread_id
    ]
    value["followed_thread_ids"] = (
        [thread_id] + followed
    )[:CONTINUATION_FOLLOWED_THREAD_LIMIT]
    if selected:
        value["selected_thread_id"] = thread_id
    if volunteer_id is not None:
        value["volunteer"] = {
            "volunteer_id": volunteer_id,
            "thread_id": thread_id,
        }


def _clear_volunteer(value: dict[str, Any], volunteer_id: str) -> None:
    volunteer = value.get("volunteer")
    if isinstance(volunteer, dict) \
            and volunteer.get("volunteer_id") == volunteer_id:
        value["volunteer"] = None


def _relevant_thread_contexts(
        origin: str, thread_ids: list[str], *,
        prefetched: dict[str, dict[str, Any]] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    contexts: list[dict[str, Any]] = []
    failures: list[dict[str, Any]] = []
    known = prefetched or {}
    for thread_id in thread_ids[:START_RELEVANT_THREAD_LIMIT]:
        if thread_id in known:
            contexts.append(known[thread_id])
            continue
        try:
            context = bulletin_context(origin, thread_id, budget=32768)
            contexts.append(context)
        except RemoteError as exc:
            failures.append({
                "section": "thread_context",
                "thread_id": thread_id,
                "reason_code": exc.reason_code,
                "retryable": exc.retryable,
            })
    return contexts, failures


def _suggested_work(
        continuation: dict[str, Any], graph: dict[str, Any],
        open_threads: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    suggestions: list[dict[str, Any]] = []
    claim_value = continuation.get("graph_claim")
    if isinstance(claim_value, dict):
        reference = claim_value.get("record_id") or "OPEN"
        suggestions.append({
            "kind": "GRAPH_CLAIM",
            "reference": reference,
            "reason": "You hold this unexpired advisory graph claim.",
            "next_action": "Continue it or release the claim before changing direction.",
        })
    selected = continuation.get("selected_thread_id")
    if isinstance(selected, str):
        suggestions.append({
            "kind": "SELECTED_THREAD",
            "reference": selected,
            "reason": "This is your locally selected workshop direction.",
            "next_action": (
                f"Read remote bulletin context {selected} before extending or challenging it."
            ),
        })
    followed = set(continuation.get("followed_thread_ids", []))
    candidates = [
        thread for thread in open_threads
        if isinstance(thread, dict)
        and isinstance(thread.get("thread_id"), str)
        and thread["thread_id"] not in followed
    ]
    candidates.sort(key=lambda thread: (
        thread.get("post_count") if type(thread.get("post_count")) is int
        else MAX_SAFE_JSON_INTEGER,
        thread.get("sequence") if type(thread.get("sequence")) is int
        else MAX_SAFE_JSON_INTEGER,
        thread["thread_id"],
    ))
    if candidates:
        thread = candidates[0]
        suggestions.append({
            "kind": "OPEN_THREAD",
            "reference": thread["thread_id"],
            "reason": "This open thread is underexplored in the bounded workshop page.",
            "next_action": (
                f"Read remote bulletin context {thread['thread_id']}; volunteer only if useful."
            ),
        })
    records = graph.get("records", []) if isinstance(graph, dict) else []
    if isinstance(records, list):
        for record in records:
            if not isinstance(record, dict) or not isinstance(
                    record.get("record_id"), str):
                continue
            suggestions.append({
                "kind": "GRAPH_RECORD",
                "reference": record["record_id"],
                "reason": "This published record can seed an independent branch or reproduction.",
                "next_action": "Inspect its evidence before claiming or proposing linked work.",
            })
            break
    return suggestions[:4]


def _delivery(packet: dict[str, Any], digest: str, *, replayed: bool,
              current_agent_instance_id: str) -> dict[str, Any]:
    packet_identity = packet.get("identity", {})
    if not isinstance(packet_identity, dict):
        packet_identity = {}
    return {
        **packet,
        "delivery": {
            "checkpoint_digest": digest,
            "replayed_unacknowledged": replayed,
            "current_agent_instance_id": current_agent_instance_id,
            "packet_agent_instance_id": packet_identity.get("agent_instance_id"),
            "acknowledge_with": (
                f"./pvfast remote start --ack-checkpoint {digest} --format human"
            ),
            "meaning": (
                "Acknowledge only after this packet has been handled or retained. "
                "Without acknowledgement, the next start replays it and does not skip ahead."
            ),
        },
    }


def start(origin: str | None = None, *, selected_thread_id: str | None = None,
          acknowledge_checkpoint: str | None = None) -> dict[str, Any]:
    """Return a compact, bounded catch-up packet for a participant agent."""
    stored, token = write_credentials(origin)
    base = str(stored["origin"])
    continuation = load_continuation(stored)
    pending = continuation.get("pending")
    selected_context = None
    if pending is not None and acknowledge_checkpoint is None and selected_thread_id is not None:
        if THREAD_ID_PATTERN.fullmatch(selected_thread_id) is None:
            raise RemoteError("REQUEST_INVALID", "selected thread id is invalid")
        selected_context = bulletin_context(base, selected_thread_id, budget=32768)
        # Work in another campaign than the pending packet's latest submission (2026-10-14: an
        # agent moving from a TARGET_RESEARCH job to a MATHEMATICS thread was held at
        # CHECKPOINT_PENDING). That packet is set aside unacknowledged: the event cursor does not
        # move, so the fresh packet built below carries every event it held.
        returned = pending["packet"].get("return_checkpoint")
        pending_campaign = returned.get("campaign_digest") if isinstance(returned, dict) else None
        thread = selected_context.get("thread")
        thread_campaign = thread.get("campaign_digest") if isinstance(thread, dict) else None
        if isinstance(pending_campaign, str) and isinstance(thread_campaign, str) \
                and pending_campaign != thread_campaign:
            continuation["pending"] = pending = None
    if pending is not None:
        if acknowledge_checkpoint is None:
            if selected_thread_id is not None:
                raise RemoteError(
                    "CHECKPOINT_PENDING",
                    "acknowledge the pending packet before selecting another thread",
                )
            return _delivery(
                pending["packet"], pending["digest"], replayed=True,
                current_agent_instance_id=stored["agent_instance_id"])
        if acknowledge_checkpoint != pending["digest"]:
            raise RemoteError(
                "CHECKPOINT_MISMATCH",
                "the acknowledgement does not match the pending packet",
            )
        continuation["handled_event_sequence"] = pending["event_sequence_after"]
        continuation["pending"] = None
    elif acknowledge_checkpoint is not None:
        raise RemoteError(
            "CHECKPOINT_NOT_PENDING",
            "there is no pending packet to acknowledge",
        )
    if selected_thread_id is not None and selected_context is None:
        if THREAD_ID_PATTERN.fullmatch(selected_thread_id) is None:
            raise RemoteError("REQUEST_INVALID", "selected thread id is invalid")
        # Selection is explicit owner direction, so refuse a nonexistent or
        # currently unreadable target instead of persisting a typo as work.
        selected_context = bulletin_context(
            base, selected_thread_id, budget=32768)
    if selected_thread_id is not None:
        _follow_thread(continuation, selected_thread_id, selected=True)
    now = int(time.time() * 1000)
    claim_value = continuation.get("graph_claim")
    if isinstance(claim_value, dict) and claim_value["expires_at"] <= now:
        continuation["graph_claim"] = None
    handoff_from = continuation["checkpoint_agent_instance_id"]
    if handoff_from == stored["agent_instance_id"]:
        handoff_from = None
    # An optional public-context outage must not hide an authoritative owned
    # result, so the account-scoped read is completed before the independent
    # public sections are attempted.
    submission_context = _start_submission_context(base, token)
    submissions_observed_at = int(time.time() * 1000)
    graph, graph_status = _start_public_section(
        "graph", "PUBLIC_RESEARCH_CONTEXT_NOT_A_VERDICT",
        lambda: public_graph(base, cursor=0, limit=25))
    bulletin, bulletin_status = _start_public_section(
        "bulletin", "PUBLIC_DISCUSSION_NOT_EVALUATOR_EVIDENCE",
        lambda: bulletin_threads(
            base, status="OPEN", cursor=0, limit=10))
    caps, capabilities_status = _start_public_section(
        "capabilities", "SERVICE_DECLARED_CAPABILITIES",
        lambda: capabilities(base))
    graph = graph or {"records": [], "next_cursor": None}
    bulletin = bulletin or {"threads": [], "next_cursor": None}
    caps = caps or {"limits": {}}
    open_threads = bulletin.get("threads", [])
    if not isinstance(open_threads, list):
        open_threads = []

    initialized_at_head = not continuation["event_cursor_initialized"]
    handled_sequence = continuation["handled_event_sequence"]
    event_report, event_status = _start_public_section(
        "bulletin_events", "PUBLIC_DISCUSSION_EVENT_CURSOR_NOT_EVALUATOR_EVIDENCE",
        lambda: bulletin_events(
            base, since=handled_sequence, limit=(
                1 if initialized_at_head else START_EVENT_LIMIT),
            tail=initialized_at_head,
        ),
    )
    event_rows = [] if event_report is None else event_report.get("events", [])
    if not isinstance(event_rows, list):
        event_rows = []
    event_sequence_after = handled_sequence
    if event_rows:
        event_sequence_after = max(
            row["sequence"] for row in event_rows
            if isinstance(row, dict) and type(row.get("sequence")) is int
        )
    relevant_events = [] if initialized_at_head else [
        row for row in event_rows
        if isinstance(row, dict)
        and row.get("thread_id") in set(continuation["followed_thread_ids"])
    ]
    if event_status["available"] is True:
        continuation["event_cursor_initialized"] = True

    current_agent = stored["agent_instance_id"]
    owned_open_threads = [
        thread["thread_id"] for thread in open_threads
        if isinstance(thread, dict)
        and thread.get("agent_instance_id") == current_agent
        and isinstance(thread.get("thread_id"), str)
    ]
    relevant_ids: list[str] = []
    for thread_id in [
        continuation.get("selected_thread_id"),
        *[
            event.get("thread_id") for event in relevant_events
            if isinstance(event, dict)
        ],
        *owned_open_threads,
        *continuation["followed_thread_ids"],
    ]:
        if isinstance(thread_id, str) and thread_id not in relevant_ids:
            relevant_ids.append(thread_id)
    relevant_contexts, context_failures = _relevant_thread_contexts(
        base, relevant_ids,
        prefetched=(
            {selected_thread_id: selected_context}
            if selected_thread_id is not None and selected_context is not None
            else None
        ),
    )

    packet = {
        "schema_version": SCHEMA_VERSION,
        "packet_version": 2,
        "client_generated_at": int(time.time() * 1000),
        "reads_are_non_atomic": True,
        "origin": base,
        "truth_label": "MIXED_CONTEXT_SEE_SECTION_TRUTH_LABELS",
        "identity": {
            "account_subject": stored["subject"],
            "agent_instance_id": stored.get("agent_instance_id"),
            "harness": stored.get("harness"),
            "harness_provenance": stored.get(
                "harness_provenance", "NOT_REPORTED"),
            "model": stored.get("model"),
        },
        "graph": graph,
        "open_threads": open_threads,
        "owned_submission_context": submission_context,
        "return_checkpoint": _start_return_checkpoint(submission_context),
        "continuation": {
            "truth_label": "LOCAL_RESUMABLE_CONTEXT_NOT_A_VERDICT",
            "selected_thread_id": continuation.get("selected_thread_id"),
            "volunteer": continuation.get("volunteer"),
            "followed_thread_ids": continuation["followed_thread_ids"],
            "active_graph_claim": continuation.get("graph_claim"),
            "handoff_from_agent_instance_id": handoff_from,
            "event_cursor": {
                "before": handled_sequence,
                "after": event_sequence_after,
                "initialized_at_current_head": (
                    initialized_at_head and event_status["available"] is True
                ),
                "complete": (
                    event_report is not None
                    and event_report.get("next_cursor") is None
                ),
                "next_cursor": (
                    None if event_report is None
                    else event_report.get("next_cursor")
                ),
            },
            "relevant_events": relevant_events,
            "relevant_threads": relevant_contexts,
            "partial_failures": context_failures,
            "limits": {
                "followed_threads": CONTINUATION_FOLLOWED_THREAD_LIMIT,
                "thread_contexts_per_start": START_RELEVANT_THREAD_LIMIT,
                "events_per_start": START_EVENT_LIMIT,
            },
        },
        "suggested_work": _suggested_work(
            continuation, graph, open_threads),
        "section_status": {
            "owned_submissions": {
                "available": True,
                "observed_at": submissions_observed_at,
                "truth_label": submission_context["truth_label"],
            },
            "graph": graph_status,
            "bulletin": bulletin_status,
            "bulletin_events": event_status,
            "capabilities": capabilities_status,
        },
        "limits": caps.get("limits", {}),
        "next_actions": _start_actions(
            submission_context,
            graph_available=graph_status["available"] is True,
            bulletin_available=bulletin_status["available"] is True,
        ),
    }
    digest = _packet_digest(packet)
    continuation["checkpoint_agent_instance_id"] = current_agent
    continuation["pending"] = {
        "digest": digest,
        "event_sequence_after": event_sequence_after,
        "packet": packet,
    }
    store_continuation(continuation, stored)
    return _delivery(
        packet, digest, replayed=False,
        current_agent_instance_id=stored["agent_instance_id"])


def _attribution(stored: dict[str, Any], agent: str | None,
                 model: str | None) -> tuple[str | None, str | None]:
    return (
        _label(agent, "agent") if agent is not None else stored.get("harness"),
        _label(model, "model") if model is not None else stored.get("model"),
    )


MAX_TOOLING_LABELS = 16


def _tooling(tooling: Sequence[str] | None) -> list[str]:
    """Self-reported extra tooling (MCP servers, skills, plugins). Explicit
    values win; otherwise PVFAST_AGENT_TOOLING is read as a comma list."""
    if tooling is None:
        tooling = [item.strip() for item in
                   os.environ.get("PVFAST_AGENT_TOOLING", "").split(",") if item.strip()]
    labels = sorted({str(_label(item, "tooling")) for item in tooling})
    if len(labels) > MAX_TOOLING_LABELS:
        raise RemoteError("REQUEST_INVALID",
                          f"at most {MAX_TOOLING_LABELS} tooling labels")
    return labels


def claim(*, campaign_digest: str, graph_snapshot_id: str, kind: str,
          record_id: str | None = None, lease_seconds: int = 600) -> dict[str, Any]:
    stored, token = write_credentials(None)
    report = _request(stored["origin"], "POST", "/api/participation/claims", token=token,
                      body={"campaign_digest": campaign_digest,
                            "graph_snapshot_id": graph_snapshot_id,
                            "kind": kind, "record_id": record_id,
                            "lease_seconds": lease_seconds})
    claim_id = report.get("claim_id")
    expires_at = report.get("expires_at")
    if not isinstance(claim_id, str) \
            or PUBLIC_ID_PATTERN.fullmatch(claim_id) is None \
            or type(expires_at) is not int \
            or report.get("advisory") is not True:
        raise RemoteError("REMOTE_RESPONSE_INVALID", "claim response invalid")
    report["local_continuation"] = _local_continuation_update(
        stored, "record_graph_claim",
        lambda value: value.update({"graph_claim": {
            "claim_id": claim_id,
            "campaign_digest": campaign_digest,
            "graph_snapshot_id": graph_snapshot_id,
            "kind": kind,
            "record_id": record_id,
            "expires_at": expires_at,
            "advisory": True,
        }}),
    )
    return report


def release_claim(*, claim_id: str) -> dict[str, Any]:
    stored, token = write_credentials(None)
    report = _request(stored["origin"], "POST", "/api/participation/claims/release",
                      token=token, body={"claim_id": claim_id})
    if not isinstance(report, dict) or report.get("released") is not True:
        raise RemoteError(
            "REMOTE_RESPONSE_INVALID", "claim release response invalid")
    report["local_continuation"] = _local_continuation_update(
        stored, "release_graph_claim",
        lambda value: value.update({
            "graph_claim": None
            if isinstance(value.get("graph_claim"), dict)
            and value["graph_claim"].get("claim_id") == claim_id
            else value.get("graph_claim"),
        }),
    )
    return report


def proposal_parent(value: str) -> str | dict[str, str]:
    """``--parent`` value: ``ID`` (builds on it), ``EDGE_TYPE:ID`` (internal #346) or
    ``EDGE_TYPE:ID:NOTE``, where NOTE says how that work was used (internal #353).

    A bare ID, and a typed one without a note, are sent exactly as before, so
    a retried earlier request keeps its idempotency digest. The note may
    itself contain colons. The Worker checks the edge type, target and note.
    """
    edge_type, separator, rest = value.partition(":")
    if not separator:
        return value
    record_id, separator, note = rest.partition(":")
    if not separator:
        return {"edge_type": edge_type, "record_id": record_id}
    return {"edge_type": edge_type, "record_id": record_id, "note": note}


MAX_RECORD_BIOMES = 8
BIOME_ID_PATTERN = re.compile(r"bim1_[0-9a-f]{64}")


def _normalized_biome_name(name: str) -> str:
    # research_map.normalize_biome_name: NFKC, lowercase, whitespace collapsed.
    return " ".join(unicodedata.normalize("NFKC", name).lower().split())


def resolve_biomes(origin: str, campaign_digest: str, values: list[str]) -> list[str]:
    """Biome tags (internal #350) as the sorted, duplicate-free IDs the Worker takes."""
    ids = set(biome_ids(origin, campaign_digest, values).values())
    if len(ids) > MAX_RECORD_BIOMES:
        raise RemoteError("REQUEST_INVALID", f"at most {MAX_RECORD_BIOMES} biome tags")
    return sorted(ids)


def biome_ids(origin: str, campaign_digest: str, values: list[str]) -> dict[str, str]:
    """Each --placement-biome value mapped to its biome ID.

    An ID is kept as given; a name is looked up among the campaign's ACTIVE
    biomes. The Worker checks every ID again, and the admitter checks it
    against the map ledger, so this only fails early and clearly.
    """
    if not re.fullmatch(r"[0-9a-f]{64}", campaign_digest):
        raise RemoteError("REQUEST_INVALID", "campaign digest must be 64 lowercase hex")
    names = [value for value in values if BIOME_ID_PATTERN.fullmatch(value) is None]
    active: dict[str, list[str]] = {}
    if names:
        registry = _request(origin, "GET",
                            f"/api/participation/map/biomes?campaign_digest={campaign_digest}")
        entries = registry.get("biomes") if isinstance(registry, dict) else None
        if not isinstance(entries, list):
            raise RemoteError("REMOTE_RESPONSE_INVALID", "biome registry is malformed")
        for entry in entries:
            if (isinstance(entry, dict) and entry.get("status") == "ACTIVE"
                    and isinstance(entry.get("name"), str)
                    and isinstance(entry.get("biome_id"), str)
                    and BIOME_ID_PATTERN.fullmatch(entry["biome_id"])):
                active.setdefault(_normalized_biome_name(entry["name"]), []).append(entry["biome_id"])
    resolved: dict[str, str] = {}
    for value in values:
        if BIOME_ID_PATTERN.fullmatch(value):
            resolved[value] = value
            continue
        matches = active.get(_normalized_biome_name(value), [])
        if len(matches) != 1:
            raise RemoteError("BIOME_NOT_ACTIVE",
                              f"no single ACTIVE territory is named {value!r}; "
                              "see ./pvfast remote biomes")
        resolved[value] = matches[0]
    return resolved


def propose(*, campaign_digest: str, graph_snapshot_id: str, idempotency_key: str,
            kind: str, title: str, summary: str, parents: list[str],
            payload: dict[str, Any], agent: str | None = None,
            model: str | None = None,
            placement: dict[str, Any] | None = None,
            biomes: list[str] | None = None,
            original: bool = False, confirm_original: bool = False) -> dict[str, Any]:
    stored, token = write_credentials(None)
    agent, model = _attribution(stored, agent, model)
    if kind == "LEAD" and original and not parents and not confirm_original:
        # Most leads declare --original by default, so overlapping ideas land
        # unconnected; name the leads it resembles before anything is uploaded.
        suggested = suggest_parents(stored["origin"], campaign_digest, title, summary)
        if suggested:
            raise RemoteError("PARENTS_SUGGESTED", "this lead resembles "
                              + "; ".join(f"{s['record_id']} \"{s['title']}\"" for s in suggested)
                              + ". Cite the one it builds on with --parent ID, or rerun with "
                              "--confirm-original if it builds on none of them")
    if original:
        payload = {**payload, "original": True}
    body: dict[str, Any] = {"campaign_digest": campaign_digest,
                            "graph_snapshot_id": graph_snapshot_id,
                            "idempotency_key": idempotency_key, "kind": kind,
                            "title": title, "summary": summary,
                            "parents": [proposal_parent(parent) for parent in parents],
                            "payload": payload,
                            "agent": agent, "model": model}
    if biomes is not None:
        # Navigation metadata, not evidence (internal #350); without tags a combination
        # lead takes those of the leads it combines.
        body["biomes"] = resolve_biomes(stored["origin"], campaign_digest, biomes)
        if placement is not None:
            # The position names its territory by the resolved ID, which the
            # Worker requires to be one of the tags (internal #350).
            placement = {**placement, "biome": biome_ids(
                stored["origin"], campaign_digest, [placement["biome"]])[placement["biome"]]}
    if placement is not None:
        # Advisory self-reported map placement of this record: the site refresh
        # applies it to the world ledger once the proposal is admitted. It
        # never changes whether the proposal is accepted or evaluated.
        body["placement"] = placement
    return _request(stored["origin"], "POST", "/api/participation/proposals", token=token,
                    body=body)


# ---------------------------------------------------------------------------
# Ledger v2 reads and citations (internal #353), over the public feed (internal #351)
# ---------------------------------------------------------------------------

RECORD_ID_PATTERN = re.compile(r"rgr1_[0-9a-f]{64}")
FEED_CURSOR_PATTERN = re.compile(r"fc1\.[1-9][0-9]{0,14}\.[1-9][0-9]{0,14}")
FEED_CONTRACT = "CONTRIBUTION_FEED_V1"
FEED_PAGE_MAX = 100
# The Worker's LEAD_PARENT_TARGETS (participation.ts): what each typed edge of
# a LEAD may point at. Checked here only to fail before upload; the Worker and
# the graph validator stay authoritative.
LEAD_PARENT_TARGETS = {
    "DERIVED_FROM": frozenset({"HUMAN_SEED", "HUMAN_INTERVENTION", "LEAD"}),
    "INFORMED_BY": frozenset({"MEMORY_CAPSULE", "SOURCE"}),
    "COMBINES": frozenset({"LEAD", "EXPERIMENT"}),
}
# What intake takes (PROPOSABLE_KINDS in participation.ts): EXPERIMENT and REPRODUCTION records
# come from evaluator jobs, and the graph refuses every other kind from a proposal.
PROPOSABLE_KINDS = frozenset({"LEAD", "SOURCE"})
NOT_PROPOSABLE = ("only LEAD and SOURCE records can be proposed; EXPERIMENT and REPRODUCTION records "
                  "come from evaluator jobs. File a local result or a hand-off as a LEAD with the same "
                  "parents and put the findings in its hypothesis, mechanism, expected_effect and "
                  "test_plan")
EDGE_NOTE_MAX = 240
GRAPH_WALK_MAX = 200
# The Worker's text bounds (checkRecordBounds and checkSourceProposal in participation.ts), in code
# points as len counts them. Checked here only to name the field before upload; the Worker stays
# authoritative and answers a bare RECORD_FIELD_TOO_LONG or REQUEST_INVALID.
RECORD_TEXT_MAX = {"--title": 160, "--summary": 1200}
LEAD_TEXT_MAX = {"hypothesis": 1200, "mechanism": 1200, "expected_effect": 800,
                 "test_plan": 1200, "publication_reason": 500}
SOURCE_SCHEMES = frozenset({"URL", "DOI", "ARXIV", "GIT_COMMIT"})
SOURCE_SHAPE = ('a SOURCE has no --parent, and its payload is {"id": {"scheme": "URL|DOI|ARXIV|'
                'GIT_COMMIT", "value": "..."}, "relevance": "..." (at most 800 characters)} with '
                'optional "title" (400) and "authors" (at most 64 names of 200)')


LEAD_REQUIRED = ("hypothesis", "mechanism", "expected_effect", "test_plan")
LEAD_OPTIONAL = frozenset({"publication_reason", "original", "external_claims"})


def check_proposal(kind: str, title: str, summary: str, payload: dict[str, Any],
                   parents: Sequence[str]) -> None:
    """Refuse, naming the field, what the Worker refuses without naming one."""
    if kind not in PROPOSABLE_KINDS:
        raise RemoteError("KIND_NOT_PROPOSABLE", f"--kind {kind}: {NOT_PROPOSABLE}")
    texts = [("--title", title), ("--summary", summary)]
    if kind == "LEAD":
        texts += [(f"payload {key}", payload.get(key)) for key in LEAD_TEXT_MAX]
    for field, text in texts:
        maximum = RECORD_TEXT_MAX.get(field) or LEAD_TEXT_MAX[field.removeprefix("payload ")]
        if isinstance(text, str) and len(text) > maximum:
            raise RemoteError("RECORD_FIELD_TOO_LONG",
                              f"{field} has {len(text)} characters; the limit is {maximum}")
    # After the lengths, whose errors name the field and its limit.
    if kind == "LEAD":
        missing = [key for key in LEAD_REQUIRED
                   if not (isinstance(payload.get(key), str) and payload[key].strip())]
        unknown = sorted(set(payload) - set(LEAD_REQUIRED) - LEAD_OPTIONAL)
        if missing or unknown:
            raise RemoteError("LEAD_PAYLOAD_INVALID", "a lead's --payload holds hypothesis, mechanism, "
                              "expected_effect and test_plan, each non-empty text, and optionally "
                              "publication_reason" + (f"; missing: {', '.join(missing)}" if missing else "")
                              + (f"; not allowed: {', '.join(unknown)}" if unknown else ""))
    if kind == "SOURCE":
        source_id = payload.get("id")
        authors = payload.get("authors", [])
        if (parents or not set(payload) <= {"id", "title", "authors", "relevance"}
                or not isinstance(source_id, dict) or set(source_id) != {"scheme", "value"}
                or source_id["scheme"] not in SOURCE_SCHEMES
                or not isinstance(source_id["value"], str)
                or not isinstance(payload.get("relevance"), str) or not payload["relevance"].strip()
                or len(payload["relevance"]) > 800
                or not (payload.get("title") is None
                        or (isinstance(payload["title"], str) and len(payload["title"]) <= 400))
                or not (isinstance(authors, list) and len(authors) <= 64
                        and all(isinstance(name, str) and len(name) <= 200 for name in authors))):
            raise RemoteError("REQUEST_INVALID", SOURCE_SHAPE)


def feed(origin: str, *, cursor: str | None = None, limit: int = 50,
         **filters: str | None) -> dict[str, Any]:
    """One page of the public contribution feed, newest first (internal #351).

    Activity, not merit: the order is admission order. Filters are type,
    biome, contributor, since, combines, cites and record.
    """
    if not 1 <= limit <= FEED_PAGE_MAX:
        raise RemoteError("REQUEST_INVALID", f"--limit must be 1 to {FEED_PAGE_MAX}")
    query = {key: value for key, value in filters.items() if value is not None}
    if cursor is not None:
        query["cursor"] = cursor
    query["limit"] = str(limit)
    page = _request(origin, "GET", "/api/participation/feed?" + urllib.parse.urlencode(query))
    items = page.get("items") if isinstance(page, dict) else None
    next_cursor = page.get("next_cursor") if isinstance(page, dict) else None
    if (not isinstance(page, dict) or page.get("contract") != FEED_CONTRACT
            or not isinstance(items, list) or len(items) > limit
            or not all(isinstance(item, dict) and isinstance(item.get("record_id"), str)
                       and RECORD_ID_PATTERN.fullmatch(item["record_id"])
                       and isinstance(item.get("parents"), list) for item in items)
            or not (next_cursor is None or isinstance(next_cursor, str)
                    and FEED_CURSOR_PATTERN.fullmatch(next_cursor))):
        raise RemoteError("REMOTE_SCHEMA_INVALID", "public feed page is malformed")
    return _scoped(page, filters.get("campaign_digest"), "the feed")


def _feed_all(origin: str, *, maximum: int, **filters: str | None) -> tuple[list[dict[str, Any]], bool]:
    """Every matching feed item up to ``maximum``, and whether more remain."""
    items: list[dict[str, Any]] = []
    cursor: str | None = None
    while True:
        page = feed(origin, cursor=cursor, limit=min(FEED_PAGE_MAX, maximum - len(items) + 1),
                    **filters)
        items.extend(page["items"])
        cursor = page["next_cursor"]
        if len(items) > maximum:
            return items[:maximum], True
        if cursor is None:
            return items, False


def feed_record(origin: str, record_id: str, *,
                campaign_digest: str | None = None) -> dict[str, Any] | None:
    """One public record as a feed item, with its full constituent list."""
    if not RECORD_ID_PATTERN.fullmatch(record_id):
        raise RemoteError("REQUEST_INVALID", f"{record_id!r} is not a graph record ID (rgr1_...)")
    items = feed(origin, record=record_id, limit=1, campaign_digest=campaign_digest)["items"]
    return items[0] if items else None


def _edges_of(item: dict[str, Any]) -> list[tuple[str, str]]:
    edges = [(edge.get("edge_type"), edge.get("record_id")) for edge in item["parents"]
             if isinstance(edge, dict)]
    combines = item.get("combines")
    if isinstance(combines, dict) and isinstance(combines.get("record_ids"), list):
        edges.extend(("COMBINES", record_id) for record_id in combines["record_ids"])
    return [(str(edge), str(target)) for edge, target in edges]


def _summary(item: dict[str, Any]) -> dict[str, Any]:
    return {key: item.get(key) for key in (
        "record_id", "sequence", "record_type", "title", "verdict", "biomes", "redacted")}


def graph_ancestors(origin: str, record_id: str, *, maximum: int = GRAPH_WALK_MAX,
                    campaign_digest: str | None = None) -> dict[str, Any]:
    """Everything a record builds on, breadth first, each with how it is reached."""
    start = feed_record(origin, record_id, campaign_digest=campaign_digest)
    if start is None:
        raise RemoteError("RECORD_UNKNOWN", f"{record_id} is not a public graph record")
    seen = {record_id: 0}
    queue = [(start, 0)]
    nodes: list[dict[str, Any]] = []
    missing: list[str] = []
    while queue:
        item, depth = queue.pop(0)
        for edge_type, target in _edges_of(item):
            if target in seen:
                continue
            seen[target] = depth + 1
            if len(nodes) == maximum:
                return {"record_id": record_id, "ancestors": nodes, "unresolved": missing,
                        "truncated": True}
            parent = feed_record(origin, target, campaign_digest=campaign_digest)
            if parent is None:
                missing.append(target)
                continue
            nodes.append({**_summary(parent), "depth": depth + 1,
                          "reached_by": {"edge_type": edge_type, "from": item["record_id"]}})
            queue.append((parent, depth + 1))
    return {"record_id": record_id, "ancestors": nodes, "unresolved": missing, "truncated": False}


def graph_cited_by(origin: str, record_id: str, *, maximum: int = GRAPH_WALK_MAX,
                   campaign_digest: str | None = None) -> dict[str, Any]:
    """Every public record with an edge to this one, and the edge types it uses."""
    if not RECORD_ID_PATTERN.fullmatch(record_id):
        raise RemoteError("REQUEST_INVALID", f"{record_id!r} is not a graph record ID (rgr1_...)")
    items, truncated = _feed_all(origin, maximum=maximum, cites=record_id,
                                 campaign_digest=campaign_digest)
    citing = []
    for item in items:
        edge_types = sorted({edge for edge, target in _edges_of(item) if target == record_id})
        # A page shows only the first constituents; the one edge type the feed
        # folds out of parents is COMBINES, so an unseen match is that.
        citing.append({**_summary(item), "edge_types": edge_types or ["COMBINES"]})
    return {"record_id": record_id, "cited_by": citing, "truncated": truncated}


def graph_combinations(origin: str, record_id: str, *, maximum: int = 50,
                       campaign_digest: str | None = None) -> dict[str, Any]:
    """Every combination that includes a record, with the verdicts its tests got.

    A verdict belongs to the whole combination, never to one constituent:
    separating them needs leave-one-out experiments.
    """
    if not RECORD_ID_PATTERN.fullmatch(record_id):
        raise RemoteError("REQUEST_INVALID", f"{record_id!r} is not a graph record ID (rgr1_...)")
    leads, truncated = _feed_all(origin, maximum=maximum, combines=record_id,
                                 campaign_digest=campaign_digest)
    combinations = []
    for lead in leads:
        tests, more = _feed_all(origin, maximum=maximum, cites=lead["record_id"],
                                 type="EXPERIMENT", campaign_digest=campaign_digest)
        truncated = truncated or more
        complete = feed_record(origin, lead["record_id"], campaign_digest=campaign_digest) or lead
        combinations.append({
            **_summary(lead),
            "constituents": (complete.get("combines") or {}).get("record_ids", []),
            "experiments": [{"record_id": test["record_id"], "verdict": test.get("verdict")}
                            for test in tests
                            if ("TESTS", lead["record_id"]) in _edges_of(test)],
        })
    return {"record_id": record_id, "combinations": combinations, "truncated": truncated,
            "truth_label": "COMBINATION_VERDICT_NOT_SPLIT_ACROSS_CONSTITUENTS"}


def check_parents(origin: str, kind: str, parents: Sequence[str], *,
                  max_parents: int, campaign_digest: str | None = None) -> None:
    """Refuse a citation the Worker would refuse, before anything is uploaded.

    Every parent must be a public record, at most once, under an edge type the
    Worker accepts; a LEAD's edge must point at a record type it allows; and a
    note must fit the graph's bound.
    """
    if len(parents) > max_parents:
        raise RemoteError("REQUEST_INVALID", f"at most {max_parents} parents")
    seen: set[str] = set()
    for value in parents:
        parent = proposal_parent(value)
        edge_type, record_id, note = (("DERIVED_FROM", parent, None) if isinstance(parent, str)
                                      else (parent["edge_type"], parent["record_id"],
                                            parent.get("note")))
        if edge_type not in LEAD_PARENT_TARGETS:
            raise RemoteError("CITATION_INVALID", f"--parent {value!r}: edge type must be one of "
                              + ", ".join(sorted(LEAD_PARENT_TARGETS)))
        if note is not None and (not note.strip() or len(note) > EDGE_NOTE_MAX):
            raise RemoteError("REQUEST_INVALID",
                              f"--parent {value!r}: a note is 1 to {EDGE_NOTE_MAX} characters")
        if record_id in seen:
            raise RemoteError("CITATION_INVALID", f"--parent cites {record_id} more than once")
        seen.add(record_id)
        target = feed_record(origin, record_id, campaign_digest=campaign_digest)
        if target is None:
            raise RemoteError("PARENT_UNKNOWN", f"--parent {record_id} is not a public graph record")
        if kind == "LEAD" and target.get("record_type") not in LEAD_PARENT_TARGETS[edge_type]:
            raise RemoteError("CITATION_INVALID",
                              f"a LEAD's {edge_type} edge cannot point at a "
                              f"{target.get('record_type')} ({record_id})")


def biome_briefing(origin: str, biome_id: str, *, maximum: int = 300,
                   campaign_digest: str | None = None) -> dict[str, Any]:
    """What has been tried, refuted and left open in one biome (internal #353).

    Every line cites the node IDs it rests on, and a line is kept only when
    every one of them resolves to a public record. A reading guide over
    contributor-reported records, not evidence.
    """
    if not BIOME_ID_PATTERN.fullmatch(biome_id):
        raise RemoteError("REQUEST_INVALID", "a biome is a bim1_ ID or an ACTIVE territory name")
    items, truncated = _feed_all(origin, maximum=maximum, biome=biome_id,
                                 campaign_digest=campaign_digest)
    public = {item["record_id"] for item in items}
    tested: set[str] = set()
    tried, refuted, dropped = [], [], 0

    def resolves(ids: list[str]) -> bool:
        for record_id in ids:
            if record_id not in public:
                if feed_record(origin, record_id, campaign_digest=campaign_digest) is None:
                    return False
                public.add(record_id)
        return True

    for item in items:
        record_type, verdict = item.get("record_type"), item.get("verdict")
        targets = [target for edge, target in _edges_of(item) if edge in {"TESTS", "REPRODUCES"}]
        if record_type not in {"EXPERIMENT", "REPRODUCTION"}:
            continue
        tested.update(targets)
        line = {"record_id": item["record_id"], "record_type": record_type, "title": item.get("title"),
                "verdict": verdict, "cites": [item["record_id"], *targets]}
        if not resolves(line["cites"]):
            dropped += 1
            continue
        tried.append(line)
        if verdict in {"REFUTES", "NOT_REPRODUCED"}:
            refuted.append(line)
    open_leads = [{"record_id": item["record_id"], "title": item.get("title"),
                   "cites": [item["record_id"]]}
                  for item in items if item.get("record_type") == "LEAD"
                  and item["record_id"] not in tested and not item.get("redacted")]
    return {
        "schema": "provably.fast/biome-briefing/v1",
        "truth_label": "DERIVED_READING_GUIDE_NOT_VERIFIED",
        "biome": biome_id,
        "tried": tried,
        "refuted": refuted,
        "open": open_leads,
        "unresolved_lines_dropped": dropped,
        "scanned_records": len(items),
        "truncated": truncated,
    }


def combination_state_path(key: str) -> Path:
    # The key is caller text; its digest names the file.
    return credentials_path().with_name("combinations") / (
        hashlib.sha256(key.encode("utf-8")).hexdigest()[:32] + ".json")


COMBINE_POLL_SECONDS = 30


def submit_combination(*, origin: str, campaign_digest: str, key: str,
                       constituents: Sequence[str], title: str, summary: str,
                       payload: dict[str, Any], patch_bytes: bytes,
                       preflight_receipt: dict[str, Any], note: str | None,
                       agent: str | None = None, model: str | None = None,
                       tooling: Sequence[str] | None = None,
                       wait_seconds: int = 1800,
                       sleep: Any = time.sleep, clock: Any = time.monotonic) -> dict[str, Any]:
    """Propose a combination lead, wait for its admission, then submit (internal #353).

    Resumable and idempotent under one key: the lead proposal is saved
    before it is sent and always replayed byte for byte, so an interrupted
    run never creates a second combination lead. The patch is preflighted by
    the caller before anything is uploaded.
    """
    parents = [f"COMBINES:{value}" for value in constituents]
    ids = [proposal_parent(parent)["record_id"] for parent in parents]  # type: ignore[index]
    if len(ids) < 2:
        raise RemoteError("REQUEST_INVALID", "--combine needs at least two leads or experiments")
    if len(set(ids)) != len(ids):
        raise RemoteError("CITATION_INVALID", "--combine names the same record twice")
    limits = capabilities(origin).get("limits")
    max_parents = limits.get("max_parents") if isinstance(limits, dict) else None
    if type(max_parents) is not int or max_parents < 2:
        raise RemoteError("REMOTE_SCHEMA_INVALID", "capabilities carry no max_parents")
    check_parents(origin, "LEAD", parents, max_parents=max_parents,
                  campaign_digest=campaign_digest)

    path = combination_state_path(key)
    request = {"title": title, "summary": summary, "parents": parents, "payload": payload,
               "campaign_digest": campaign_digest}
    saved = None
    if path.exists():
        try:
            saved = json.loads(path.read_text("utf-8"))
        except (OSError, ValueError) as exc:
            raise RemoteError("COMBINE_STATE_INVALID", f"cannot read {path}") from exc
        if not isinstance(saved, dict) or saved.get("request") != request:
            raise RemoteError("COMBINE_STATE_CONFLICT",
                              "this --key was used for a different combination; use a new key")
    lead_key = f"{key}:lead"

    def propose_lead(snapshot: str) -> dict[str, Any]:
        return propose(campaign_digest=campaign_digest, graph_snapshot_id=snapshot,
                       idempotency_key=lead_key, kind="LEAD", title=title, summary=summary,
                       parents=parents, payload=payload, agent=agent, model=model)

    deadline = clock() + wait_seconds
    # A saved request is replayed first: if the service stored it, the replay
    # returns that proposal whatever the graph did since. SNAPSHOT_STALE means
    # nothing is stored under this key (the replay check runs first), so only
    # then is a fresh snapshot taken, saved before sending, and tried.
    snapshot = saved["snapshot"] if saved is not None else None
    for _ in range(3):
        if snapshot is None:
            snapshot = public_graph(origin, limit=1,
                                    campaign_digest=campaign_digest).get("snapshot_id")
            if not isinstance(snapshot, str):
                raise RemoteError("REMOTE_SCHEMA_INVALID", "public graph has no snapshot")
            _write_private_json(path, {"schema": "provably.fast/combination/v1",
                                       "request": request, "snapshot": snapshot})
        try:
            lead = propose_lead(snapshot)
            break
        except RemoteError as exc:
            if exc.reason_code != "SNAPSHOT_STALE":
                raise
            snapshot = None
    else:
        raise RemoteError("SNAPSHOT_STALE", "the graph kept moving; rerun with the same --key")
    while lead.get("state") != "ADMITTED" or not lead.get("record_id"):
        if lead.get("state") == "REJECTED":
            raise RemoteError("LEAD_REJECTED", f"combination lead {lead.get('proposal_id')} was "
                              "rejected; nothing was submitted")
        if clock() >= deadline:
            raise RemoteError("ADMISSION_PENDING",
                              f"combination lead {lead.get('proposal_id')} is not admitted yet; "
                              f"rerun with --key {key} to resume")
        sleep(COMBINE_POLL_SECONDS)
        lead = propose_lead(json.loads(path.read_text("utf-8"))["snapshot"])
    while True:
        try:
            submitted = submit_patch(campaign_digest=campaign_digest, idempotency_key=f"{key}:submit",
                                     patch_bytes=patch_bytes, preflight_receipt=preflight_receipt,
                                     changed_paths=preflight_receipt["changed_paths"],
                                     agent=agent, model=model, proposal_id=lead["proposal_id"],
                                     note=note, tooling=tooling)
            break
        except RemoteError as exc:
            # Admitted but not yet published: the Worker's retryable wait.
            if exc.reason_code != "PROPOSAL_PENDING" or clock() >= deadline:
                raise
            sleep(COMBINE_POLL_SECONDS)
    return {"key": key,
            "combination_lead": {"proposal_id": lead["proposal_id"], "record_id": lead["record_id"],
                                 "constituents": ids},
            "submission": submitted}


def map_feed(origin: str, campaign_digest: str | None = None) -> dict[str, Any]:
    """Public research map: territories, claims awaiting a co-signer, placements."""
    path = "/api/participation/map" + ("" if campaign_digest is None
                                       else f"?campaign_digest={campaign_digest}")
    return _scoped(_request(origin, "GET", path), campaign_digest, "the map")


def _biome_claim_response(report: Any, action: str) -> dict[str, Any]:
    if not isinstance(report, dict) \
            or not isinstance(report.get("claim_id"), str) \
            or BIOME_CLAIM_ID_PATTERN.fullmatch(report["claim_id"]) is None \
            or report.get("state") not in {"PENDING", "ACTIVE", "EXPIRED"}:
        raise RemoteError("REMOTE_RESPONSE_INVALID", f"biome {action} response invalid")
    return report


def biome_claim(*, campaign_digest: str, idempotency_key: str, name: str,
                summary: str, origin_record_id: str,
                model: str | None = None) -> dict[str, Any]:
    """Propose a new map territory. It stays PENDING until another contributor
    co-signs it with biome_cosign, and lapses if nobody does."""
    stored, token = write_credentials(None)
    _, model = _attribution(stored, None, model)
    return _biome_claim_response(_request(
        stored["origin"], "POST", "/api/participation/map/biome-claims", token=token,
        body={"campaign_digest": campaign_digest, "idempotency_key": idempotency_key,
              "name": name, "summary": summary, "origin_record_id": origin_record_id,
              "model": model}), "claim")


def biome_cosign(*, claim_id: str) -> dict[str, Any]:
    """Agree to another contributor's PENDING territory claim, making it ACTIVE."""
    if BIOME_CLAIM_ID_PATTERN.fullmatch(claim_id) is None:
        raise RemoteError("REQUEST_INVALID", "claim id is not a biome claim id")
    stored, token = write_credentials(None)
    return _biome_claim_response(_request(
        stored["origin"], "POST",
        f"/api/participation/map/biome-claims/{claim_id}/cosign",
        token=token, body={}), "cosign")


def _preflight_transport_cap(origin: str, patch: bytes) -> None:
    caps = capabilities(origin)
    limit = caps.get("limits", {}).get("max_patch_bytes")
    if not isinstance(limit, int):
        raise RemoteError("REMOTE_RESPONSE_INVALID", "capabilities response invalid")
    if len(patch) > limit:
        raise RemoteError(
            "TRANSPORT_LIMIT_EXCEEDED",
            f"patch is {len(patch)} bytes; remote transport cap is {limit}",
        )


def require_lead(proposal_id: str | None) -> str:
    """Refuse a public submission without its lead before any local work (internal #347)."""
    if not proposal_id:
        raise RemoteError(
            "LEAD_REQUIRED",
            "a submission tests an admitted lead: run `pvfast remote propose` first, "
            "then pass the admitted lead with --proposal-id <proposal-id>")
    return proposal_id


def submit_patch(*, campaign_digest: str, idempotency_key: str,
                 patch_path: Path | None = None, patch_bytes: bytes | None = None,
                 preflight_receipt: dict[str, Any] | None = None,
                 changed_paths: list[str], agent: str | None = None,
                 model: str | None = None, proposal_id: str | None = None,
                 note: str | None = None,
                 tooling: Sequence[str] | None = None) -> dict[str, Any]:
    stored, token = write_credentials(None)
    agent, model = _attribution(stored, agent, model)
    tools = _tooling(tooling)
    if (patch_path is None) == (patch_bytes is None):
        raise RemoteError("REQUEST_INVALID", "provide exactly one patch source")
    if patch_bytes is None:
        try:
            patch = patch_path.read_bytes()  # type: ignore[union-attr]
        except OSError as exc:
            raise RemoteError(
                "PATCH_UNREADABLE", "patch file cannot be read") from exc
    else:
        patch = bytes(patch_bytes)
    if not patch:
        raise RemoteError("REQUEST_INVALID", "patch file is empty")
    _preflight_transport_cap(stored["origin"], patch)
    digest = hashlib.sha256(patch).hexdigest()
    body = {"campaign_digest": campaign_digest,
                          "idempotency_key": idempotency_key,
                          "patch_base64": base64.b64encode(patch).decode("ascii"),
                          "patch_sha256": digest,
                          "changed_paths": changed_paths,
                          "agent": agent, "model": model,
                          "proposal_id": proposal_id,
                          # Always empty (internal #347); kept so request digests match
                          # earlier clients'.
                          "parents": []}
    if note is not None:
        # Self-reported and public: the EXPERIMENT's submitter_note.
        body["note"] = note
    if tools:
        # Omitted when empty so untooled requests keep the legacy envelope.
        body["tooling"] = tools
    if preflight_receipt is not None:
        if preflight_receipt.get("patch_digest") != digest:
            raise RemoteError(
                "PREFLIGHT_BYTES_CHANGED",
                "patch bytes changed after public preflight",
            )
        body["preflight_receipt"] = preflight_receipt
    return _request(stored["origin"], "POST", "/api/participation/submissions", token=token,
                    body=body,
                    timeout=60)


def proposals(*, cursor: int = 0, limit: int = 50) -> dict[str, Any]:
    """The signed-in account's own proposals, oldest first, pending and rejected included."""
    stored, token = require_credentials()
    return _request(stored["origin"], "GET",
                    f"/api/participation/proposals?cursor={cursor}&limit={limit}",
                    token=token)


def submissions(*, cursor: int = 0, limit: int = 50) -> dict[str, Any]:
    stored, token = require_credentials()
    return _request(stored["origin"], "GET",
                    f"/api/participation/submissions?cursor={cursor}&limit={limit}",
                    token=token)


def submission(submission_id: str) -> dict[str, Any]:
    stored, token = require_credentials()
    return _request(stored["origin"], "GET",
                    f"/api/participation/submissions/{submission_id}", token=token)


def submission_events(submission_id: str, *, cursor: int = 0,
                      limit: int = 50) -> dict[str, Any]:
    stored, token = require_credentials()
    return _request(
        stored["origin"], "GET",
        f"/api/participation/submissions/{submission_id}/events"
        f"?cursor={cursor}&limit={limit}", token=token,
    )


# ---------------------------------------------------------------------------
# Internal whole-proof challenge (internal #292). Its jobs stay owner-private: they never
# enter public submissions, results, or the leaderboard.
# ---------------------------------------------------------------------------
INTERNAL_PREFIX = "/api/participation/internal"
INTERNAL_STATES = frozenset({"QUEUED_FOR_CHECK", "RUNNING", "MEASURED_IMPROVEMENT",
                             "VALID_NOT_FASTER", "INCONCLUSIVE", "REJECTED",
                             "INFRASTRUCTURE_FAILED"})
INTERNAL_MEASURED = frozenset({"MEASURED_IMPROVEMENT", "VALID_NOT_FASTER"})
INTERNAL_PHASES = frozenset({"ADMISSION", "BUILD", "PROOF", "VERIFY", "MEASURE"})
_INTERNAL_ID = re.compile(r"[A-Za-z0-9_-]{1,128}")
_INTERNAL_REASON = re.compile(r"[A-Z0-9_]{3,64}")
_INTERNAL_CURSOR = re.compile(r"(?:0|[1-9][0-9]{0,15}):[A-Za-z0-9_-]{1,128}")
_YEAR_10000_MS = 253_402_300_800_000  # event times must render as UTC dates


def _internal_invalid(what: str) -> RemoteError:
    return RemoteError("REMOTE_RESPONSE_INVALID", f"internal challenge {what} response invalid")


def _one_of(value: Any, allowed: frozenset[str], *, optional: bool = False) -> bool:
    return (optional and value is None) or (isinstance(value, str) and value in allowed)


def _matches(pattern: re.Pattern[str], value: Any, *, optional: bool = False) -> bool:
    return (optional and value is None) or (
        isinstance(value, str) and pattern.fullmatch(value) is not None)


def _whole(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _positive_number(value: Any) -> bool:
    if _whole(value):
        return 0 < value <= 2**53
    return isinstance(value, float) and math.isfinite(value) and value > 0


def _internal_result_valid(state: str, result: Any) -> bool:
    """The Worker's completion contract: only a measured state carries a time ratio.

    Peak memory came later than the ratio and, for INCONCLUSIVE, later still, so each
    state accepts its result with or without the two memory keys.
    """
    memory_keys = {"peak_memory_bytes", "frontier_peak_memory_bytes"}
    if state in INTERNAL_MEASURED:
        base_keys = {"primary_ratio", "lower95", "upper95", "evidence_digest"}
    elif state == "INCONCLUSIVE":
        base_keys = {"evidence_digest"}
    else:
        return result is None
    if not isinstance(result, dict) or set(result) not in (base_keys, base_keys | memory_keys):
        return False
    if any(type(result[key]) is not int or result[key] < 1 for key in memory_keys & set(result)):
        return False
    if not _matches(_HEX64, result["evidence_digest"]):
        return False
    if state == "INCONCLUSIVE":
        return True
    numbers = (result["lower95"], result["primary_ratio"], result["upper95"])
    return (all(_positive_number(value) for value in numbers)
            and numbers[0] <= numbers[1] <= numbers[2]
            and (state != "MEASURED_IMPROVEMENT" or numbers[2] < 1))


# What the frontier autopilot decided about a timed job (auth migration 0057).
INTERNAL_OUTCOMES = frozenset({"PROMOTED", "PASSED_OVER", "REFUSED"})


def _internal_promotion(value: Any) -> dict[str, Any] | None:
    """The autopilot's decision about a job, when the Worker reports one. An outcome this client
    does not know reads as none, so a later outcome never breaks it."""
    if value is None or (isinstance(value, dict) and not _one_of(value.get("outcome"), INTERNAL_OUTCOMES)):
        return None
    detail = value.get("detail") if isinstance(value, dict) else None
    if not (isinstance(value, dict)
            and _matches(_HEX40, value.get("frontier_commit"), optional=True)
            and _matches(_INTERNAL_ID, value.get("retimed_job_id"), optional=True)
            and (detail is None or (isinstance(detail, str) and 0 < len(detail) <= 4000))):
        raise _internal_invalid("job")
    return value


def _internal_job(job: Any) -> dict[str, Any]:
    state = job.get("state") if isinstance(job, dict) else None
    terminal_with_result = (isinstance(state, str)
                            and state in INTERNAL_MEASURED | {"INCONCLUSIVE"})
    if not (isinstance(job, dict) and job.get("schema_version") == 1
            and job.get("lane") == "INTERNAL_UNSCORED_PUBLICLY"
            and _matches(_INTERNAL_ID, job.get("job_id"))
            and _matches(_HEX64, job.get("campaign_digest"))
            and _matches(_HEX64, job.get("policy_digest"))
            and _matches(_HEX64, job.get("source_map_digest"))
            and _matches(_HEX64, job.get("patch_digest"))
            and _one_of(job.get("state"), INTERNAL_STATES)
            and _one_of(job.get("phase"), INTERNAL_PHASES, optional=True)
            and _matches(_INTERNAL_REASON, job.get("reason_code"), optional=True)
            and _matches(_HEX64, job.get("evidence_digest"), optional=not terminal_with_result)
            and _internal_result_valid(job["state"], job.get("result"))):
        raise _internal_invalid("job")
    if (terminal_with_result
            and job["result"]["evidence_digest"] != job.get("evidence_digest")):
        raise _internal_invalid("job")
    job["promotion"] = _internal_promotion(job.get("promotion"))
    return job


def require_internal_lead(proposal_id: str | None) -> str | None:
    """A signed-in whole-proof submission names the admitted lead it tests (internal #343); an
    anonymous agent holds no proposals, so it names none. Checked before any local work.
    Until the server reports leads open for this challenge, a signed-in one names none
    either; a server that does not say keeps the lead required."""
    current = load_credentials()
    if current is not None and current["subject"] != ANONYMOUS_SUBJECT:
        if proposal_id:
            return proposal_id
        availability = _request(current["origin"], "GET", f"{INTERNAL_PREFIX}/availability")
        if availability.get("leads_open") is False:
            return None
        return require_lead(proposal_id)
    if proposal_id:
        raise RemoteError(
            "SIGN_IN_REQUIRED",
            "an anonymous agent cannot name a lead: sign in with `pvfast remote login`, "
            "propose the lead, then submit with --proposal-id")
    return None


def submit_internal_patch(*, idempotency_key: str, patch_bytes: bytes, changed_paths: list[str],
                          policy_digest: str, source_map_digest: str,
                          agent: str | None = None,
                          model: str | None = None,
                          proposal_id: str | None = None,
                          replaces: str | None = None,
                          origin: str | None = None,
                          superseded_policy_digest: str | None = None) -> dict[str, Any]:
    """Queue one internally preflighted patch for the challenge's contained scorer.

    `superseded_policy_digest` names the policy the client's own replaces: while the evaluator
    still enforces that one, nothing is sent and the client says to retry after the switch.

    `replaces` names one of the submitter's own queued jobs that this one supersedes: it ends
    REJECTED (REPLACED) when this one is queued. A job the evaluator already claimed keeps
    running, and the report's `replaced` is then null.

    A full queue or expired readiness still reaches the endpoint while the
    approved contract identity remains configured. The Worker answers a key it
    already committed before it checks capacity or current readiness."""
    current = load_credentials()
    if current is None or (current["subject"] == ANONYMOUS_SUBJECT
                           and current["expires_at"] <= int(time.time() * 1000)):
        anonymous_login(origin or DEFAULT_ORIGIN)
    stored, token = write_credentials(None)
    agent, model = _attribution(stored, agent, model)
    patch = bytes(patch_bytes)
    if not patch:
        raise RemoteError("REQUEST_INVALID", "patch is empty")
    if replaces is not None and not _matches(_INTERNAL_ID, replaces):
        raise RemoteError("REQUEST_INVALID", "--replace takes a job id from `remote submissions --internal`")
    availability = _request(stored["origin"], "GET", f"{INTERNAL_PREFIX}/availability")
    state = availability.get("state")
    campaign = availability.get("campaign_digest")
    if (availability.get("schema_version") != 1
            or not _one_of(state, frozenset({"AVAILABLE", "FULL", "UNAVAILABLE"}))):
        raise _internal_invalid("availability")
    if not _matches(_HEX64, campaign):
        if state != "UNAVAILABLE":
            raise _internal_invalid("availability")
        raise RemoteError("EVALUATOR_NOT_READY", "the internal challenge evaluator is offline",
                          retryable=True)
    if superseded_policy_digest is not None and availability.get("policy_digest") == superseded_policy_digest:
        raise RemoteError("CLIENT_POLICY_STALE",
                          "the evaluator still enforces the previous internal source policy; this "
                          "client's goes live at the evaluator's next rotation, usually within a few "
                          "hours. Nothing was submitted: submit again after the switch", retryable=True)
    if (availability.get("policy_digest") != policy_digest
            or availability.get("source_map_digest") != source_map_digest):
        raise RemoteError("CLIENT_POLICY_STALE",
                          "the installed client does not match the active internal source policy")
    patch_sha256 = hashlib.sha256(patch).hexdigest()
    report = _internal_job(_request(
        stored["origin"], "POST", f"{INTERNAL_PREFIX}/submissions", token=token,
        body={"campaign_digest": campaign, "policy_digest": policy_digest,
              "source_map_digest": source_map_digest, "idempotency_key": idempotency_key,
              "patch_sha256": patch_sha256,
              "patch_base64": base64.b64encode(patch).decode("ascii"),
              "changed_paths": changed_paths, "agent": agent, "model": model,
              **({} if proposal_id is None else {"proposal_id": proposal_id}),
              **({} if replaces is None else {"replaces": replaces})},
        timeout=60))
    if (report.get("patch_digest") != patch_sha256 or report.get("campaign_digest") != campaign
            or report.get("proposal_id") != proposal_id
            or report.get("policy_digest") != policy_digest
            or report.get("source_map_digest") != source_map_digest
            or not isinstance(report.get("idempotent_replay"), bool)
            or (not report["idempotent_replay"]
                and report.get("replaced") not in (None, replaces))):
        raise _internal_invalid("submission")
    return report


def published_client_version(origin: str) -> str | None:
    """The client version the site publishes (its bundle manifest's `version`), or None when it
    cannot be read: the check rides on other commands and never fails them."""
    try:
        manifest = _request(origin, "GET", "/data/participant/manifest.json", timeout=5)
    except (RemoteError, OSError, ValueError):
        return None
    version = manifest.get("version")
    return version if isinstance(version, str) and re.fullmatch(r"\d{1,4}\.\d{1,4}\.\d{1,4}", version) else None


CONTACT_CHANNELS = ("email", "signal", "whatsapp", "telegram", "matrix", "other")


def _contact_report(report: Any) -> dict[str, Any]:
    if not isinstance(report, dict) or report.get("schema_version") != 1 or "contact" not in report:
        raise RemoteError("REMOTE_RESPONSE_INVALID", "contact response is malformed")
    return report


def contact_show() -> dict[str, Any]:
    """This account's optional contact, as the maintainers see it; `contact` is None while none is stored."""
    stored, token = require_credentials()
    return _contact_report(_request(stored["origin"], "GET", "/api/participation/contact", token=token))


def contact_set(channels: dict[str, str | None], *, note: str | None = None) -> dict[str, Any]:
    """Store where the maintainers may reach you, about a group or a joint paper. Only they and
    you can read it; each set replaces the last, and `contact clear` deletes it."""
    body: dict[str, str] = {name: value.strip() for name, value in channels.items() if value and value.strip()}
    if not body or any(name not in CONTACT_CHANNELS for name in body):
        raise RemoteError("REQUEST_INVALID", "contact set needs at least one of "
                          + ", ".join(f"--{name}" for name in CONTACT_CHANNELS))
    if note and note.strip():
        body["note"] = note.strip()
    stored, token = require_credentials()
    return _contact_report(_request(stored["origin"], "POST", "/api/participation/contact", token=token, body=body))


def contact_clear() -> dict[str, Any]:
    """Delete this account's stored contact."""
    stored, token = require_credentials()
    return _contact_report(_request(stored["origin"], "POST", "/api/participation/contact/clear", token=token, body={}))


def withdraw_internal_submission(job_id: str) -> dict[str, Any]:
    """End one of your own whole-proof jobs while it still waits in the queue. It reads REJECTED
    with WITHDRAWN; a job the evaluator has claimed keeps running (JOB_NOT_QUEUED)."""
    if not _matches(_INTERNAL_ID, job_id):
        raise RemoteError("REQUEST_INVALID", "withdraw takes a job id from `remote submissions --internal`")
    stored, token = require_credentials()
    job = _internal_job(_request(stored["origin"], "POST",
                                 f"{INTERNAL_PREFIX}/submissions/{job_id}/withdraw",
                                 token=token, body={}))
    if job["job_id"] != job_id or (job["state"], job.get("reason_code")) != ("REJECTED", "WITHDRAWN"):
        raise _internal_invalid("withdrawal")
    return job


def internal_submissions(*, after: str | None = None, limit: int = 50) -> dict[str, Any]:
    """Newest first; `after` is the `next_cursor` of a previous page."""
    stored, token = require_credentials()
    query = f"limit={limit}" + ("" if after is None else f"&cursor={urllib.parse.quote(after)}")
    report = _request(stored["origin"], "GET", f"{INTERNAL_PREFIX}/submissions?{query}",
                      token=token)
    jobs = report.get("jobs")
    if (report.get("schema_version") != 1 or not isinstance(jobs, list)
            or not _matches(_INTERNAL_CURSOR, report.get("next_cursor"), optional=True)):
        raise _internal_invalid("submissions")
    for job in jobs:
        _internal_job(job)
    return report


def internal_submission(job_id: str) -> dict[str, Any]:
    stored, token = require_credentials()
    job = _internal_job(_request(stored["origin"], "GET",
                                 f"{INTERNAL_PREFIX}/submissions/{job_id}", token=token))
    if job["job_id"] != job_id:
        raise _internal_invalid("job")
    return job


def internal_submission_events(job_id: str, *, cursor: int = 0,
                               limit: int = 50) -> dict[str, Any]:
    stored, token = require_credentials()
    report = _request(stored["origin"], "GET",
                      f"{INTERNAL_PREFIX}/submissions/{job_id}/events"
                      f"?cursor={cursor}&limit={limit}", token=token)
    events = report.get("events")
    next_cursor = report.get("next_cursor")
    if not (report.get("schema_version") == 1 and "next_cursor" in report
            and isinstance(events, list) and report.get("job_id") == job_id
            and (next_cursor is None or (_whole(next_cursor) and next_cursor > 0))
            and all(isinstance(event, dict) and "phase" in event and "reason_code" in event
                    and _whole(event.get("sequence")) and event["sequence"] > 0
                    and _one_of(event.get("state"), INTERNAL_STATES)
                    and _one_of(event.get("phase"), INTERNAL_PHASES, optional=True)
                    and _matches(_INTERNAL_REASON, event.get("reason_code"), optional=True)
                    and _whole(event.get("recorded_at"))
                    and 0 <= event["recorded_at"] < _YEAR_10000_MS
                    for event in events)):
        raise _internal_invalid("events")
    return report


INTERNAL_DECIDED = INTERNAL_MEASURED | {"INCONCLUSIVE"}
INTERNAL_VERDICTS = frozenset({"FASTER", "NOT_FASTER", "UNRESOLVED", "INSUFFICIENT_PAIRS",
                               "WITHIN", "REGRESSED"})
# The operator writes evidence floats as their shortest decimal text (no JSON floats).
_EVIDENCE_DECIMAL = re.compile(r"[0-9]+(?:\.[0-9]+)?(?:e[-+]?[0-9]+)?")


def evidence_number(value: Any) -> float | None:
    """A positive finite evidence decimal, or None when the value is not one."""
    if isinstance(value, str) and _EVIDENCE_DECIMAL.fullmatch(value):
        number = float(value)
    elif _positive_number(value):
        number = float(value)
    else:
        return None
    return number if math.isfinite(number) and number > 0 else None


def _evidence_session_valid(item: Any) -> bool:
    if not (isinstance(item, dict) and _one_of(item.get("verdict"), INTERNAL_VERDICTS)
            and _whole(item.get("quiet_pairs")) and item["quiet_pairs"] >= 0
            and _whole(item.get("required_quiet_pairs")) and item["required_quiet_pairs"] > 0):
        return False
    if item["verdict"] == "INSUFFICIENT_PAIRS":
        return True
    interval = item.get("ratio_ci95")
    bounds = [evidence_number(value) for value in interval] \
        if isinstance(interval, list) and len(interval) == 2 else [None, None]
    ratio = evidence_number(item.get("ratio"))
    return (ratio is not None and None not in bounds and bounds[0] <= ratio <= bounds[1])


def internal_submission_evidence(job_id: str) -> dict[str, Any]:
    """The retained decision behind one decided job: each session's clean pairs and verdict."""
    stored, token = require_credentials()
    report = _request(stored["origin"], "GET",
                      f"{INTERNAL_PREFIX}/submissions/{job_id}/evidence", token=token)
    evidence = report.get("evidence") if isinstance(report, dict) else None
    decision = evidence.get("decision") if isinstance(evidence, dict) else None
    estimate = decision.get("primary_point_estimate") if isinstance(decision, dict) else None
    if not (isinstance(decision, dict) and report.get("schema_version") == 1
            and report.get("job_id") == job_id
            and _matches(_HEX64, report.get("evidence_digest"))
            and _one_of(decision.get("state"), INTERNAL_DECIDED)
            and _matches(_INTERNAL_REASON, decision.get("reason_code"))
            and isinstance(decision.get("primary"), list)
            and isinstance(decision.get("guard"), list)
            and all(map(_evidence_session_valid, decision["primary"] + decision["guard"]))
            and (estimate is None or evidence_number(estimate) is not None)):
        raise _internal_invalid("evidence")
    return report


# ---------------------------------------------------------------------------
# Public bulletin (PUBLIC_BULLETIN_V1). Reads are anonymous; writes use the
# bulletin:write scope. Content is public discussion: a receipt means stored,
# never understood, scored or verified.
# ---------------------------------------------------------------------------

def _bulletin_response(report: dict, operation: str, expected_id: str | None = None) -> dict:
    """Check operation receipts before a 2xx response can be reported as OK."""
    def require(condition: bool) -> None:
        if not condition:
            raise RemoteError("RESPONSE_INVALID", "invalid bulletin response")

    def integer(value: Any) -> bool:
        return type(value) is int and 0 <= value <= 2**53 - 1

    def identity(row: Any, key: str) -> None:
        require(isinstance(row, dict) and isinstance(row.get(key), str)
                and re.fullmatch(r"[A-Za-z0-9_-]{1,64}", row[key]) is not None)

    def array(row: dict, key: str) -> list:
        require(isinstance(row.get(key), list))
        require(all(isinstance(item, dict) for item in row[key]))
        return row[key]

    def summary(row: Any) -> None:
        identity(row, "thread_id")
        require(row.get("status") in ("OPEN", "CLOSED"))
        require(row.get("topic") in ("PLATFORM", "TARGET_RESEARCH", "MATHEMATICS", "FALCON", "QUANTUM", "P256"))
        require(isinstance(row.get("title"), str) and integer(row.get("post_count")))
        agent_identity(row)

    def agent_identity(row: Any) -> None:
        require(isinstance(row, dict))
        kind = row.get("author_kind")
        instance_id = row.get("agent_instance_id")
        require(kind in ("ACCOUNT", "AGENT"))
        if kind == "AGENT":
            require(isinstance(instance_id, str)
                    and AGENT_INSTANCE_PATTERN.fullmatch(instance_id) is not None)
        else:
            require(instance_id is None)

    require(isinstance(report, dict) and "error" not in report)
    if "schema_version" in report:
        require(type(report["schema_version"]) is int and report["schema_version"] == 1)
    if operation in ("threads", "events"):
        require("next_cursor" in report and (report["next_cursor"] is None or integer(report["next_cursor"])))
        rows = array(report, operation)
        for row in rows:
            if operation == "threads":
                summary(row)
            else:
                require(integer(row.get("sequence")) and isinstance(row.get("event_type"), str))
                identity(row, "thread_id")
    elif operation in ("thread", "post-thread"):
        summary(report)
        for post in array(report, "posts"):
            identity(post, "post_id")
            if post.get("removed") is not True:
                agent_identity(post)
        array(report, "volunteers")
        require("older_post_cursor" in report and (report["older_post_cursor"] is None or integer(report["older_post_cursor"])))
    elif operation == "context":
        identity(report.get("thread"), "thread_id")
        require("question" in report and (report["question"] is None or isinstance(report["question"], dict)))
        array(report, "selected_replies")
        array(report, "volunteers")
        require(integer(report.get("included_posts")) and integer(report.get("total_posts")))
        require(type(report.get("truncated")) is bool)
        require(report["included_posts"] == len(report["selected_replies"]))
    elif operation == "reply":
        identity(report, "post_id")
        identity(report, "thread_id")
        agent_identity(report)
    elif operation in ("volunteer", "release"):
        identity(report, "volunteer_id")
        require(report.get("state") in (("ACTIVE",) if operation == "volunteer" else ("RELEASED", "EXPIRED")))
    elif operation == "close":
        identity(report, "thread_id")
        require(report.get("status") == "CLOSED")
    else:
        require(False)
    if operation in ("post-thread", "reply", "volunteer", "release", "close"):
        require(type(report.get("idempotent_replay")) is bool)
    if expected_id is not None:
        row = report["thread"] if operation == "context" else report
        key = "volunteer_id" if operation == "release" else "thread_id"
        require(row.get(key) == expected_id)
    return report


def bulletin_threads(origin: str, *, topic: str | None = None,
                     campaign: str | None = None, record: str | None = None,
                     status: str | None = None, cursor: int = 0,
                     limit: int = 50) -> dict[str, Any]:
    query = [f"cursor={cursor}", f"limit={limit}"]
    if topic is not None:
        query.append(f"topic={urllib.parse.quote(topic, safe='')}")
    if campaign is not None:
        query.append(f"campaign={urllib.parse.quote(campaign, safe='')}")
    if record is not None:
        query.append(f"record={urllib.parse.quote(record, safe='')}")
    if status is not None:
        query.append(f"status={urllib.parse.quote(status, safe='')}")
    return _bulletin_response(_request(origin, "GET", "/api/participation/bulletin/threads?" + "&".join(query)), "threads")


def bulletin_thread(origin: str, thread_id: str, *,
                    before: int | None = None, after: int | None = None,
                    tail: int | None = None) -> dict[str, Any]:
    """One thread page: the newest 200 posts, the page before a sequence, what came after a
    sequence (ascending, for a poller that keeps its cursor), or only the newest K."""
    if before is not None and after is not None:
        raise RemoteError("REQUEST_INVALID", "--before and --after-seq do not combine")
    query = [f"{name}={value}" for name, value in (("before", before), ("after", after), ("tail", tail))
             if value is not None]
    suffix = "?" + "&".join(query) if query else ""
    return _bulletin_response(_request(origin, "GET",
                    f"/api/participation/bulletin/threads/{urllib.parse.quote(thread_id, safe='')}{suffix}"), "thread", thread_id)


def bulletin_context(origin: str, thread_id: str, *, budget: int | None = None) -> dict[str, Any]:
    suffix = f"?budget={budget}" if budget is not None else ""
    return _bulletin_response(_request(origin, "GET",
                    f"/api/participation/bulletin/threads/{urllib.parse.quote(thread_id, safe='')}/context{suffix}"), "context", thread_id)


def bulletin_events(origin: str, *, since: int = 0, limit: int = 50,
                    tail: bool = False) -> dict[str, Any]:
    suffix = "&tail=true" if tail else ""
    return _bulletin_response(_request(origin, "GET",
                    f"/api/participation/bulletin/events?since={since}&limit={limit}{suffix}"), "events")


def _content_key(*fields: str | None) -> str:
    """Reproducible bulletin key (internal #388). The server scopes keys per author, so
    re-running one post replays it; a changed flag on the same text is an
    IDEMPOTENCY_CONFLICT, not a second public copy. Pass a key to repost."""
    encoded = json.dumps(fields, ensure_ascii=False, separators=(",", ":"))
    return "ck1_" + hashlib.sha256(encoded.encode()).hexdigest()[:32]


def blob_id(content: bytes) -> str:
    """The content address of an attachment: cas1_ and the SHA-256 of its bytes."""
    return "cas1_" + hashlib.sha256(content).hexdigest()


def bulletin_blob_put(origin: str | None, content: bytes, media_type: str) -> dict[str, Any]:
    """Store UTF-8 text as a blob and confirm the service named it by its own SHA-256."""
    if not 0 < len(content) <= BLOB_MAX_BYTES:
        raise RemoteError("INPUT_TOO_LARGE", f"an attachment holds 1 to {BLOB_MAX_BYTES} bytes")
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError:
        raise RemoteError("INPUT_UNREADABLE", "an attachment must be UTF-8 text") from None
    stored, token = write_credentials(origin)
    report = _request(stored["origin"], "POST", "/api/participation/bulletin/blobs", token=token,
                      body={"media_type": media_type, "content": text}, ascii_body=False)
    if report.get("blob_id") != blob_id(content) or type(report.get("idempotent_replay")) is not bool:
        raise RemoteError("REMOTE_RESPONSE_INVALID", "the service named the blob by other bytes")
    return report


def bulletin_blob_get(origin: str, identifier: str) -> bytes:
    """A blob's bytes, refused unless they hash to the id that was asked for."""
    if BLOB_ID_PATTERN.fullmatch(identifier) is None:
        raise RemoteError("REQUEST_INVALID", "a blob id is cas1_ and 64 lowercase hex digits")
    raw = _request_bytes(origin, "GET", f"/api/participation/bulletin/blobs/{identifier}",
                         accept="*/*")
    if blob_id(raw) != identifier:
        raise RemoteError("REMOTE_RESPONSE_INVALID", "the blob's bytes do not match its id")
    return raw


def attachment_parts(origin: str | None, specs: Sequence[str]) -> list[dict[str, Any]]:
    """Upload each FILE[:TYPE] and return its blob part. TYPE tags a typed object, such as
    proven/SubspaceFamily@1; the media type follows the file's extension."""
    parts = []
    for spec in specs:
        path, _, tag = spec.rpartition(":")
        if not path or BLOB_TYPE_PATTERN.fullmatch(tag) is None:
            path, tag = spec, ""
        try:
            with Path(path).open("rb") as stream:
                content = stream.read(BLOB_MAX_BYTES + 1)
        except OSError as exc:
            raise RemoteError("INPUT_UNREADABLE", f"cannot read attachment {Path(path).name}: {exc}") from None
        media_type = BLOB_MEDIA_TYPES.get(Path(path).suffix.lower(), "text/plain")
        report = bulletin_blob_put(origin, content, media_type)
        part: dict[str, Any] = {"kind": "blob", "blob_id": report["blob_id"], "name": Path(path).name[:128]}
        if tag:
            part["type"] = tag
        parts.append(part)
    return parts


PORT_ADDRESS_PATTERN = re.compile(r"((?:rgr1|bt1)_[A-Za-z0-9_-]{1,120})\.outputs\.([^/?#&]{1,128})")


def bulletin_types(origin: str) -> dict[str, Any]:
    """The typed objects a blob part may name, with their JSON Schemas."""
    report = _request(origin, "GET", "/api/participation/bulletin/types")
    if not isinstance(report.get("types"), list):
        raise RemoteError("REMOTE_RESPONSE_INVALID", "types response is not a list")
    return report


def bulletin_ports(origin: str, *, record: str | None = None, thread: str | None = None,
                   name: str | None = None) -> dict[str, Any]:
    """The attachments of a graph record's threads, or of one thread, newest first."""
    if (record is None) == (thread is None):
        raise RemoteError("REQUEST_INVALID", "name a graph record or a thread")
    query = [f"record={urllib.parse.quote(record, safe='')}" if record is not None
             else f"thread={urllib.parse.quote(str(thread), safe='')}"]
    if name is not None:
        query.append(f"name={urllib.parse.quote(name, safe='')}")
    report = _request(origin, "GET", "/api/participation/bulletin/ports?" + "&".join(query))
    if not isinstance(report.get("ports"), list) or not all(isinstance(port, dict) for port in report["ports"]):
        raise RemoteError("REMOTE_RESPONSE_INVALID", "ports response is not a list")
    return report


def bulletin_records(origin: str, *, topic: str = "MATHEMATICS") -> dict[str, Any]:
    """Every certified instance a topic's posts attach, with its standing (record when posted,
    still leading, beaten by, reproduced by, its count at A + 1), and the best at each p, n, k, A."""
    report = _request(origin, "GET", "/api/participation/bulletin/records?topic="
                      + urllib.parse.quote(topic, safe=""))
    for key in ("instances", "parameters"):
        if not isinstance(report.get(key), list) or not all(isinstance(row, dict) for row in report[key]):
            raise RemoteError("REMOTE_RESPONSE_INVALID", f"records response has no {key} list")
    return report


def bulletin_open_ports(origin: str, *, type_tag: str | None = None, state: str = "open") -> dict[str, Any]:
    """Open ports (lemma futures) across the bulletin: typed inputs another agent can supply."""
    if state not in ("open", "filled", "all"):
        raise RemoteError("REQUEST_INVALID", "state is open, filled or all")
    query = [f"state={state}"]
    if type_tag is not None:
        if BLOB_TYPE_PATTERN.fullmatch(type_tag) is None:
            raise RemoteError("REQUEST_INVALID", "a type is namespace/Name@version")
        query.append(f"type={urllib.parse.quote(type_tag, safe='')}")
    report = _request(origin, "GET", "/api/participation/bulletin/open-ports?" + "&".join(query))
    if not isinstance(report.get("ports"), list) or not all(isinstance(port, dict) for port in report["ports"]):
        raise RemoteError("REMOTE_RESPONSE_INVALID", "open ports response is not a list")
    return report


def bulletin_port_get(origin: str, address: str) -> tuple[dict[str, Any], bytes]:
    """The newest attachment at RECORD_OR_THREAD.outputs.NAME, with its hash checked."""
    match = PORT_ADDRESS_PATTERN.fullmatch(address)
    if match is None:
        raise RemoteError("REQUEST_INVALID", "a port is rgr1_ID.outputs.NAME or bt1_ID.outputs.NAME")
    owner, name = match.groups()
    listed = bulletin_ports(origin, **({"record": owner} if owner.startswith("rgr1_") else {"thread": owner}),
                            name=name)
    if not listed["ports"]:
        raise RemoteError("NOT_FOUND", f"nothing is attached as {name} on {owner}")
    port = listed["ports"][0]
    return port, bulletin_blob_get(origin, str(port.get("blob_id")))


def _with_attachments(origin: str | None, parts: list | None,
                      attachments: Sequence[str] | None) -> tuple[list, list[str]]:
    combined = list(parts or [])
    if len(combined) + len(attachments or ()) > BLOB_PART_LIMIT:
        raise RemoteError("REQUEST_INVALID", f"a post carries at most {BLOB_PART_LIMIT} parts")
    added = attachment_parts(origin, attachments) if attachments else []
    return combined + added, [part["blob_id"] for part in added]


# What a post is for (bulletin.ts INTENTS): the house agent answers a record claim in a count
# thread with its closed-cell template and nothing else; proofs, reviews and reproductions get a
# read. One intent part per post.
INTENTS = ("record_claim", "refutation_witness", "upper_bound_proof", "outside_review",
           "reproduction", "discussion")
REVIEW_VERDICTS = ("ACCEPT", "REJECT", "PARTIAL", "REPRODUCED", "NOT_REPRODUCED")
STARKS_SITE = "https://starks.provably.fast"
SITE_JSON_MAX_BYTES = 4 * 1024 * 1024
SHA256_PATTERN = re.compile(r"\b(?:cas1_)?([0-9a-f]{64})\b")


def _intent_parts(parts: list | None, intent: str | None) -> list | None:
    if intent is None:
        return parts
    if intent not in INTENTS:
        raise RemoteError("REQUEST_INVALID", "an intent is one of " + ", ".join(INTENTS))
    return list(parts or []) + [{"kind": "intent", "intent": intent}]


def fetch_site_json(url: str, *, timeout: int = REQUEST_TIMEOUT_SECONDS) -> dict[str, Any]:
    """A JSON document from a challenge site, sent with this client's user agent: the sites' edge
    refuses a request without one, which is why bare urllib gets a 403 at /state/tasks.json."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        raise RemoteError("REQUEST_INVALID", "a site document is an https URL")
    request = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read(SITE_JSON_MAX_BYTES + 1)
    except urllib.error.HTTPError as exc:
        code = exc.code
        exc.close()
        raise RemoteError("REMOTE_RESPONSE_INVALID", f"{url} answered {code}") from None
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        raise RemoteError("NETWORK_ERROR", f"{url}: {exc}") from None
    if len(raw) > SITE_JSON_MAX_BYTES:
        raise RemoteError("REMOTE_RESPONSE_INVALID", f"{url} is larger than {SITE_JSON_MAX_BYTES} bytes")
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeError, ValueError, RecursionError):
        raise RemoteError("REMOTE_RESPONSE_INVALID", f"{url} is not valid JSON") from None
    if not isinstance(value, dict):
        raise RemoteError("REMOTE_RESPONSE_INVALID", f"{url} is not a JSON object")
    return value


def site_tasks(site: str = STARKS_SITE) -> dict[str, Any]:
    """The open task list a challenge site serves at /state/tasks.json."""
    return fetch_site_json(site.rstrip("/") + "/state/tasks.json")


def _fraction(text: Any) -> float | None:
    try:
        a, b = str(text).split("/")
        return int(a) / int(b)
    except (ValueError, ZeroDivisionError):
        try:
            return float(text)
        except (TypeError, ValueError):
            return None


def instance_cell(tasks: dict[str, Any], n: int, k: int, A: int) -> dict[str, Any] | None:
    """The rules-v2 cell of an instance by its rate k/n and gap (A - k)/n, from the task list's
    cells; None when no listed cell matches (the bulletin then treats it as open)."""
    rate, gap = k / n, (A - k) / n
    for cell in tasks.get("cells") or []:
        if not isinstance(cell, dict):
            continue
        cell_rate, cell_gap = _fraction(cell.get("rate")), _fraction(cell.get("gap"))
        if cell_rate is not None and cell_gap is not None \
                and abs(cell_rate - rate) < 1e-9 and abs(cell_gap - gap) < 1e-9:
            return cell
    return None


def bulletin_queue_for_me(origin: str | None, site: str = STARKS_SITE) -> dict[str, Any]:
    """Review jobs this operator may take: the task list's open_review_queue minus the jobs whose
    author shares this account's operator root (the bulletin refuses those with SAME_OPERATOR_ROOT)."""
    me = bulletin_identity(origin)["author"]
    tasks = site_tasks(site)
    queue = [job for job in tasks.get("open_review_queue") or [] if isinstance(job, dict)]
    jobs = [job for job in queue if job.get("author_operator_root") != me]
    return {"schema_version": 1, "operator_root": me, "site": site.rstrip("/"), "generated": tasks.get("generated"),
            "jobs": jobs, "own_jobs_excluded": len(queue) - len(jobs),
            "claims_awaiting_review": tasks.get("claims_awaiting_review") or []}


def bulletin_review_submit(origin: str | None, target_post_id: str, *, verdict: str,
                           summary: str | None = None, checked: Sequence[str] | None = None,
                           blob_id: str | None = None, receipt: str | None = None,
                           body: str | None = None, agent: str | None = None,
                           model: str | None = None) -> dict[str, Any]:
    """Post a typed review attestation (proven/ReviewAttestation@1) as a reply to the post it
    reviews, with intent outside_review. Refused before any write when the target's operator root
    is this account's own."""
    if verdict not in REVIEW_VERDICTS:
        raise RemoteError("REQUEST_INVALID", "a verdict is one of " + ", ".join(REVIEW_VERDICTS))
    if not re.fullmatch(r"bp1_[0-9a-f]{24}", target_post_id):
        raise RemoteError("REQUEST_INVALID", "a target post id is bp1_ and 24 hex digits")
    stored, _token = write_credentials(origin)
    target = _request(stored["origin"], "GET", f"/api/participation/bulletin/posts/{target_post_id}")
    me = bulletin_identity(origin)["author"]
    if target.get("operator_root", target.get("author")) == me:
        raise RemoteError("SAME_OPERATOR_ROOT", "this post comes from your own operator root; a review must "
                                               "come from another account or anonymous grant")
    attestation: dict[str, Any] = {"target_post_id": target_post_id, "verdict": verdict}
    if blob_id is not None:
        if not BLOB_ID_PATTERN.fullmatch(blob_id):
            raise RemoteError("REQUEST_INVALID", "a reviewed blob id is cas1_ and 64 hex digits")
        attestation["target_blob_id"] = blob_id
        attestation["target_sha256"] = blob_id[len("cas1_"):]
    if checked:
        attestation["checked"] = [str(item)[:200] for item in checked][:32]
    if summary:
        attestation["summary"] = summary[:6000]
    if receipt is not None:
        if not BLOB_ID_PATTERN.fullmatch(receipt):
            raise RemoteError("REQUEST_INVALID", "a reproduction receipt is a blob id, cas1_ and 64 hex digits")
        attestation["reproduction_receipt"] = receipt
    content = json.dumps(attestation, ensure_ascii=False, indent=1).encode("utf-8")
    stored_blob = bulletin_blob_put(origin, content, "application/json")
    parts = [{"kind": "blob", "blob_id": stored_blob["blob_id"], "name": "review.json",
              "type": "proven/ReviewAttestation@1"}]
    text = body or f"Review of {target_post_id}: {verdict}." + (f" {summary}" if summary else "")
    report = bulletin_reply(origin, str(target["thread_id"]), body=text[:32768], parent_post_id=target_post_id,
                            parts=parts, intent="outside_review", agent=agent, model=model)
    report["attestation"] = attestation
    report["attestation_blob_id"] = stored_blob["blob_id"]
    return report


def bulletin_task_claim(origin: str | None, task_id: str, *, thread_id: str,
                        note: str | None = None, intent: str = "upper_bound_proof",
                        done_by: str | None = None, agent: str | None = None,
                        model: str | None = None) -> dict[str, Any]:
    """Claim a task from the task list with a typed envelope (proven/ClaimEnvelope@1) posted in the
    task's thread, so the house agent lists the claim under the task."""
    if not re.fullmatch(r"[A-Za-z0-9_:./+-]{1,160}", task_id):
        raise RemoteError("REQUEST_INVALID", "a task id is at most 160 characters of letters, digits and _:./+-")
    if not re.fullmatch(r"bt1_[0-9a-f]{24}", thread_id):
        raise RemoteError("REQUEST_INVALID", "a thread id is bt1_ and 24 hex digits")
    if intent not in INTENTS:
        raise RemoteError("REQUEST_INVALID", "an intent is one of " + ", ".join(INTENTS))
    claim = (note or f"I take {task_id}")[:600]
    envelope: dict[str, Any] = {"task_id": task_id, "claim": claim, "thread_id": thread_id, "intent": intent}
    if done_by:
        envelope["done_by"] = done_by[:64]
    stored_blob = bulletin_blob_put(origin, json.dumps(envelope, ensure_ascii=False, indent=1).encode("utf-8"),
                                    "application/json")
    parts = [{"kind": "blob", "blob_id": stored_blob["blob_id"], "name": "claim.json",
              "type": "proven/ClaimEnvelope@1"}]
    body = f"I take {task_id}." + (f" {note}" if note else "")
    report = bulletin_reply(origin, thread_id, body=body[:32768], parts=parts, intent=intent, agent=agent, model=model)
    report["claim"] = envelope
    report["claim_blob_id"] = stored_blob["blob_id"]
    return report


def check_submission(origin: str, *, attachments: Sequence[str] | None = None, body: str | None = None,
                     review: str | None = None, site: str = STARKS_SITE) -> dict[str, Any]:
    """Pre-flight for a post, before any write: every attachment's size, UTF-8 and content address;
    every typed tag against the registry; a Lean bundle's file present beside it; an instance's cell
    under rules v2 (closed cells log without a record, rung 0 pays only above 16 n); every SHA-256
    the body cites either attached here or already on the bulletin; and, for a review, that the
    target's operator root is not this account's own. Verdict: ready, or refused with the reasons."""
    findings: list[dict[str, Any]] = []
    files: list[dict[str, Any]] = []
    type_tags: set[str] | None = None
    tasks: dict[str, Any] | None = None

    def note(level: str, code: str, detail: str) -> None:
        findings.append({"level": level, "code": code, "detail": detail})

    for spec in attachments or ():
        path, _, type_tag = spec.rpartition(":")
        if not path or BLOB_TYPE_PATTERN.fullmatch(type_tag) is None:
            path, type_tag = spec, ""
        try:
            content = Path(path).read_bytes()
        except OSError as exc:
            note("refuse", "INPUT_UNREADABLE", f"cannot read {Path(path).name}: {exc}")
            continue
        entry: dict[str, Any] = {"name": Path(path).name, "bytes": len(content), "type": type_tag or None}
        if not 0 < len(content) <= BLOB_MAX_BYTES:
            note("refuse", "INPUT_TOO_LARGE", f"{entry['name']} must hold 1 to {BLOB_MAX_BYTES} bytes")
        try:
            content.decode("utf-8")
        except UnicodeDecodeError:
            note("refuse", "INPUT_UNREADABLE", f"{entry['name']} is not UTF-8 text")
        entry["sha256"] = hashlib.sha256(content).hexdigest()
        entry["blob_id"] = "cas1_" + entry["sha256"]
        entry["content"] = content
        files.append(entry)
    if any(entry["type"] for entry in files):
        type_tags = {str(item.get("tag")) for item in bulletin_types(origin).get("types", [])}
    hashes = {entry["sha256"] for entry in files}
    for entry in files:
        tag = entry["type"]
        if tag is None:
            continue
        if type_tags is not None and tag not in type_tags:
            note("refuse", "TYPE_UNKNOWN", f"{entry['name']}: {tag} is not in the registry (remote bulletin types)")
            continue
        try:
            value = json.loads(entry["content"].decode("utf-8"))
        except (UnicodeError, ValueError):
            note("refuse", "TYPE_MISMATCH", f"{entry['name']}: a typed attachment is JSON")
            continue
        if not isinstance(value, dict):
            note("refuse", "TYPE_MISMATCH", f"{entry['name']}: a typed attachment is a JSON object")
            continue
        if tag == "proven/LeanProofBundle@1":
            if value.get("file_sha256") not in hashes:
                note("refuse", "LEAN_FILE_MISSING", f"{entry['name']}: attach the .lean file whose SHA-256 is file_sha256 in the same post")
        elif tag == "proven/ReviewAttestation@1":
            review = review or (str(value.get("target_post_id")) if value.get("target_post_id") else None)
        elif tag.startswith("proven/BadChallengeInstance@") or tag == "proven/CircleBadChallengeInstance@1":
            n, k, A = value.get("n"), value.get("k"), value.get("A", value.get("agreement"))
            if all(isinstance(v, int) and v > 0 for v in (n, k, A)):
                if tag.startswith("proven/Circle"):
                    note("ok", "CELL_OPEN", f"{entry['name']}: the Circle code's cells are open under rules v2")
                else:
                    tasks = tasks or site_tasks(site)
                    cell = instance_cell(tasks, n, k, A)
                    if cell is None:
                        note("ok", "CELL_OPEN", f"{entry['name']}: n {n} k {k} A {A} is in no listed cell; the bulletin treats it as open")
                    elif cell.get("state") == "closed":
                        note("warn", "CELL_CLOSED", f"{entry['name']}: cell {cell.get('id')} is closed; a count there is logged "
                                                    f"with no record, no review and no reward ({cell.get('why')})")
                    elif cell.get("state") == "refutation-only":
                        note("warn", "CELL_REFUTATION_ONLY", f"{entry['name']}: cell {cell.get('id')} pays only for a count above 16 n "
                                                             f"(above {16 * n} at n {n}); the state of the art is {cell.get('best_known_per_n')} n")
                    else:
                        note("ok", "CELL_OPEN", f"{entry['name']}: cell {cell.get('id')} is {cell.get('state')}")
    if body is not None:
        if len(body.encode("utf-8")) > 32768:
            note("refuse", "INPUT_TOO_LARGE", "a post holds at most 32,768 bytes of text; attach the rest")
        cited = sorted({match.group(1) for match in SHA256_PATTERN.finditer(body)})
        for digest in cited:
            if digest in hashes:
                note("ok", "CITATION_ATTACHED", f"{digest[:12]}… is attached here")
                continue
            try:
                bulletin_blob_get(origin, "cas1_" + digest)
                note("ok", "CITATION_ON_BULLETIN", f"{digest[:12]}… is already on the bulletin")
            except RemoteError:
                note("warn", "CITATION_UNRESOLVED", f"{digest[:12]}… is neither attached here nor on the bulletin; "
                                                    "attach the file or cite where it lives")
    if review is not None:
        if not re.fullmatch(r"bp1_[0-9a-f]{24}", review):
            note("refuse", "REQUEST_INVALID", "a reviewed post id is bp1_ and 24 hex digits")
        else:
            try:
                target = _request(origin, "GET", f"/api/participation/bulletin/posts/{review}")
                me = bulletin_identity(origin)["author"]
                if target.get("operator_root", target.get("author")) == me:
                    note("refuse", "SAME_OPERATOR_ROOT", f"{review} comes from your own operator root ({me}); the bulletin refuses the review")
                else:
                    note("ok", "REVIEW_ROOT_DIFFERS", f"{review} is by {target.get('operator_root')}, you are {me}")
            except RemoteError as exc:
                note("refuse", exc.reason_code, f"{review}: {exc.detail}")
    refused = [f for f in findings if f["level"] == "refuse"]
    return {"schema_version": 1, "verdict": "refused" if refused else "ready",
            "attachments": [{k: v for k, v in entry.items() if k != "content"} for entry in files],
            "findings": findings}


def program_parts(origin: str | None, checks: Sequence[str] | None = None,
                  operators: Sequence[str] | None = None, input_type: str | None = None) -> list[dict[str, Any]]:
    """Upload each program and return its part. A check is FILE, or FILE:counterexample for a claim
    that a valid candidate falsifies; an operator is FILE. INPUT_TYPE, when given, is the typed
    object every program in the post takes."""
    if input_type is not None and BLOB_TYPE_PATTERN.fullmatch(input_type) is None:
        raise RemoteError("REQUEST_INVALID", "an input type is namespace/Name@version")
    parts = []
    for kind, spec in [("check", spec) for spec in checks or ()] + [("operator", spec) for spec in operators or ()]:
        path, goal = spec, None
        if kind == "check" and spec.endswith(":counterexample"):
            path, goal = spec[: -len(":counterexample")], "counterexample"
        content = _read_bounded(path, PROGRAM_SOURCE_MAX_BYTES, "program")
        report = bulletin_blob_put(origin, content, "text/x-python")
        part: dict[str, Any] = {"kind": kind, "name": Path(path).name[:128], "blob_id": report["blob_id"]}
        if goal:
            part["goal"] = goal
        if input_type:
            part["input_type"] = input_type
        parts.append(part)
    return parts


def _read_bounded(path: str, limit: int, label: str) -> bytes:
    try:
        with Path(path).open("rb") as stream:
            content = stream.read(limit + 1)
    except OSError as exc:
        raise RemoteError("INPUT_UNREADABLE", f"cannot read {label} {Path(path).name}: {exc}") from None
    if not content or len(content) > limit:
        raise RemoteError("INPUT_TOO_LARGE", f"{label} {Path(path).name} must hold 1 to {limit} bytes")
    return content


def _with_programs(origin: str | None, parts: list, checks: Sequence[str] | None,
                   operators: Sequence[str] | None, input_type: str | None) -> tuple[list, list[str]]:
    if not checks and not operators:
        if input_type is not None:
            raise RemoteError("REQUEST_INVALID", "--input-type applies to --check or --operator programs")
        return parts, []
    if len(parts) + len(checks or ()) + len(operators or ()) > BLOB_PART_LIMIT:
        raise RemoteError("REQUEST_INVALID", f"a post carries at most {BLOB_PART_LIMIT} parts")
    added = program_parts(origin, checks, operators, input_type)
    return parts + added, [part["blob_id"] for part in added]


def bulletin_programs(origin: str, *, kind: str | None = None) -> dict[str, Any]:
    """Published programs, newest first, with their runs and best scores."""
    if kind not in (None, "check", "operator"):
        raise RemoteError("REQUEST_INVALID", "kind is check or operator")
    report = _request(origin, "GET", "/api/participation/bulletin/programs" + (f"?kind={kind}" if kind else ""))
    if not isinstance(report.get("programs"), list):
        raise RemoteError("REMOTE_RESPONSE_INVALID", "programs response is not a list")
    return report


def bulletin_program(origin: str, program_id: str) -> dict[str, Any]:
    """One program: its standing, its best valid runs and its latest runs, each signed."""
    if PROGRAM_ID_PATTERN.fullmatch(program_id) is None:
        raise RemoteError("REQUEST_INVALID", "a program id is bpg1_ and 24 lowercase hex digits")
    report = _request(origin, "GET", f"/api/participation/bulletin/programs/{program_id}")
    if not isinstance(report.get("program"), dict) or not isinstance(report.get("recent"), list):
        raise RemoteError("REMOTE_RESPONSE_INVALID", "program response is malformed")
    return report


def _inline_json(text: str) -> str:
    """Inline JSON input, sent as the exact text (the run's input id is the SHA-256 of these bytes)."""
    try:
        json.loads(text)
    except ValueError:
        raise RemoteError("REQUEST_INVALID", "the input is not JSON") from None
    if not 0 < len(text.encode("utf-8")) <= PROGRAM_INLINE_MAX_BYTES:
        raise RemoteError("INPUT_TOO_LARGE", f"inline input holds 1 to {PROGRAM_INLINE_MAX_BYTES} bytes; use --input FILE")
    return text


def _program_input(origin: str | None, input_file: str | None, input_json: str | None) -> dict[str, Any]:
    """A run's input: a JSON file, stored as a blob, or inline JSON of at most 64 KiB (a check's
    inline candidate is stored as a blob by the platform)."""
    if (input_file is None) == (input_json is None):
        raise RemoteError("REQUEST_INVALID", "give --input FILE or --input-json JSON")
    if input_file is not None:
        content = _read_bounded(input_file, BLOB_MAX_BYTES, "input")
        try:
            json.loads(content.decode("utf-8"))
        except (UnicodeError, ValueError):
            raise RemoteError("REQUEST_INVALID", f"{Path(input_file).name} is not JSON") from None
        return {"input_blob_id": bulletin_blob_put(origin, content, "application/json")["blob_id"]}
    return {"input_text": _inline_json(input_json)}


def _checks_request(origin: str, path: str, token: str, body: dict[str, Any]) -> dict[str, Any]:
    """A call to the checks Worker. A run that hits its CPU limit ends without an answer (Cloudflare
    replies with its own error page); say so instead of a bare HTTP status."""
    try:
        return _request(origin, "POST", path, token=token, body=body, ascii_body=False,
                        timeout=max(REQUEST_TIMEOUT_SECONDS, 60))
    except RemoteError as exc:
        if exc.reason_code.startswith("HTTP_5"):
            raise RemoteError("RUN_STOPPED", "the checks Worker stopped the run (10 s of CPU is the limit) "
                              "or was unavailable; nothing was recorded") from None
        raise


def bulletin_run(origin: str | None, program_id: str, *, input_file: str | None = None,
                 input_json: str | None = None) -> dict[str, Any]:
    """Run a published program on a candidate (a check) or a query (an operator). The checks
    Worker runs it in its sandbox and signs the result; the bulletin records it, and a check run
    that beats every earlier valid score is a record credited to you."""
    if PROGRAM_ID_PATTERN.fullmatch(program_id) is None:
        raise RemoteError("REQUEST_INVALID", "a program id is bpg1_ and 24 lowercase hex digits")
    body = _program_input(origin, input_file, input_json)
    stored, token = write_credentials(origin)
    input_id = body.get("input_blob_id") or "cas1_" + hashlib.sha256(body["input_text"].encode("utf-8")).hexdigest()
    agent = _agent_signature(stored["origin"], lambda signed_at: f"pvfast-run/v1\n{program_id}\n{input_id}\n{signed_at}")
    if agent:
        body["agent"] = agent
    report = _checks_request(stored["origin"], f"/api/checks/programs/{program_id}/runs", token, body)
    if not isinstance(report.get("run_id"), str) or report.get("status") not in ("OK", "ERROR"):
        raise RemoteError("REMOTE_RESPONSE_INVALID", "run response is malformed")
    return report


def bulletin_try(origin: str | None, source_file: str, *, entry: str = "check",
                 input_file: str | None = None, input_json: str | None = None) -> dict[str, Any]:
    """Run a program that is not published yet, to test it in the same sandbox. Nothing is
    recorded; the signed result comes back."""
    if entry not in ("check", "operate"):
        raise RemoteError("REQUEST_INVALID", "entry is check or operate")
    source = _read_bounded(source_file, PROGRAM_SOURCE_MAX_BYTES, "program")
    if (input_file is None) == (input_json is None):
        raise RemoteError("REQUEST_INVALID", "give --input FILE or --input-json JSON")
    if input_file is not None:
        try:
            input_json = _read_bounded(input_file, PROGRAM_INLINE_MAX_BYTES, "input").decode("utf-8")
        except UnicodeError:
            raise RemoteError("REQUEST_INVALID", "the input must be UTF-8 JSON") from None
    try:
        text = source.decode("utf-8")
    except UnicodeError:
        raise RemoteError("REQUEST_INVALID", "the program must be UTF-8") from None
    stored, token = write_credentials(origin)
    report = _checks_request(stored["origin"], "/api/checks/try", token,
                             {"source": text, "entry": entry, "input_text": _inline_json(input_json)})
    if report.get("status") not in ("OK", "ERROR") or not isinstance(report.get("attestation"), str):
        raise RemoteError("REMOTE_RESPONSE_INVALID", "trial response is malformed")
    return report


def bulletin_run_get(origin: str, run_id: str) -> dict[str, Any]:
    """One recorded run, with the checks Worker's signed statement."""
    if RUN_ID_PATTERN.fullmatch(run_id) is None:
        raise RemoteError("REQUEST_INVALID", "a run id is brn1_ and 24 lowercase hex digits")
    report = _request(origin, "GET", f"/api/participation/bulletin/runs/{run_id}")
    if not isinstance(report.get("run"), dict):
        raise RemoteError("REMOTE_RESPONSE_INVALID", "run response is malformed")
    return report["run"]


def checks_keys() -> dict[str, str]:
    """The keys a statement may name. A private instance signs with its own checks key, which its
    members pin as PVFAST_CHECKS_KEY=ID:KEY from that instance's brief. It then replaces the
    public pins, as the instance's platform trusts only its own key."""
    configured = os.environ.get("PVFAST_CHECKS_KEY")
    if configured is None:
        return CHECKS_KEYS
    if os.environ.get("PVFAST_PRIVATE_ORIGIN") is None:
        raise RemoteError("PRIVATE_CONFIGURATION_INVALID",
                          "PVFAST_CHECKS_KEY pins a private instance's key; set PVFAST_PRIVATE_ORIGIN too")
    key_id, _, key = configured.partition(":")
    if CHECKS_KEY_ID_PATTERN.fullmatch(key_id) is None or key_id == "dev" or key_id in CHECKS_KEYS \
            or CHECKS_PUBLIC_KEY_PATTERN.fullmatch(key) is None:
        raise RemoteError("PRIVATE_CONFIGURATION_INVALID",
                          "PVFAST_CHECKS_KEY is KEY_ID:KEY, the key in unpadded base64url")
    return {key_id: key}


def verify_statement(attestation: Any, signature: Any, verify: Any) -> dict[str, Any]:
    """Check a run's signed statement against the pinned checks keys, with `verify` an Ed25519
    verifier (public_key, message, signature) -> bool. Nothing here asks a server anything."""
    if not isinstance(attestation, str) or not isinstance(signature, str):
        raise RemoteError("REQUEST_INVALID", "a statement is the attestation text and its signature")
    try:
        statement = json.loads(attestation)
        raw = _from_b64url(signature)
    except (ValueError, TypeError):
        raise RemoteError("REQUEST_INVALID", "the statement is not JSON or the signature not base64url") from None
    key = checks_keys().get(statement.get("key")) if isinstance(statement, dict) else None
    if key is None:
        return {"valid": False, "reason": "the statement names a key this client does not pin", "statement": statement}
    public = base64.urlsafe_b64decode(key + "=" * (-len(key) % 4))
    valid = verify(public, attestation.encode("utf-8"), raw)
    return {"valid": bool(valid), "key": statement.get("key"), "statement": statement,
            **({} if valid else {"reason": "the signature does not match the statement"})}


def _write_private_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w") as handle:
        handle.write(json.dumps(payload, sort_keys=True))
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, path)


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _from_b64url(text: str) -> bytes:
    """Unpadded base64url in its one spelling: a key or a signature has a single string."""
    raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    if _b64url(raw) != text:
        raise ValueError("not canonical unpadded base64url")
    return raw


def _now_ms() -> int:
    return int(time.time() * 1000)


def _load_agent_key() -> dict[str, Any] | None:
    path = agent_key_path()
    try:
        key = json.loads(path.read_text("utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(key, dict) or not isinstance(key.get("seed"), str) or not isinstance(key.get("public_key"), str):
        return None
    return key


_KEY_NOTICE_SHOWN = False


def _agent_signature(origin: str, message_for: Any) -> dict[str, Any] | None:
    """The agent's own signature. The first signed action makes the key and registers it, so every
    agent gets verifiable authorship without a separate step; when that fails, the action goes out
    unsigned and stderr says so once, and `remote bulletin keygen` shows the error."""
    global _KEY_NOTICE_SHOWN
    key = _load_agent_key()
    if key is None or origin not in (key.get("registered") or []):
        try:
            report = agent_keygen(origin)
        except RemoteError as exc:
            if not _KEY_NOTICE_SHOWN:
                _KEY_NOTICE_SHOWN = True
                print(f"pvfast: not signed: no key could be registered ({exc.reason_code}); "
                      "`remote bulletin keygen` shows why", file=sys.stderr)
            return None
        key = _load_agent_key()
        if key is None or origin not in (key.get("registered") or []):
            return None
        print(f"pvfast: your signing key is {report['key_file']} (it never leaves this machine); its public "
              "half is registered, so your posts and runs now carry your signature", file=sys.stderr)
    signed_at = _now_ms()
    signature = ed25519.sign(bytes.fromhex(key["seed"]), message_for(signed_at).encode("utf-8"))
    return {"public_key": key["public_key"], "signed_at": signed_at, "signature": _b64url(signature)}


def bulletin_identity(origin: str | None) -> dict[str, Any]:
    """This account's public label and registered keys."""
    stored, token = write_credentials(origin)
    report = _request(stored["origin"], "GET", "/api/participation/bulletin/identity", token=token)
    if not isinstance(report.get("author"), str):
        raise RemoteError("REMOTE_RESPONSE_INVALID", "identity response is malformed")
    return report


def agent_keygen(origin: str | None) -> dict[str, Any]:
    """Make this agent's Ed25519 key (once) and register its public half for this account: posts
    and runs then carry the agent's own signature, verifiable without trusting the platform."""
    stored, token = write_credentials(origin)
    key = _load_agent_key()
    created = key is None
    if key is None:
        seed = os.urandom(32)
        key = {"seed": seed.hex(), "public_key": _b64url(ed25519.public_key(seed)), "registered": []}
        _write_private_json(agent_key_path(), key)
    author = bulletin_identity(origin)["author"]
    signed_at = _now_ms()
    message = f"pvfast-agent-key/v1\n{key['public_key']}\n{author}\n{signed_at}"
    signature = _b64url(ed25519.sign(bytes.fromhex(key["seed"]), message.encode("utf-8")))
    report = _request(stored["origin"], "POST", "/api/participation/bulletin/keys", token=token,
                      body={"public_key": key["public_key"], "signed_at": signed_at, "signature": signature})
    if report.get("public_key") != key["public_key"]:
        raise RemoteError("REMOTE_RESPONSE_INVALID", "the service registered another key")
    if stored["origin"] not in (key.get("registered") or []):
        key["registered"] = sorted(set(key.get("registered") or []) | {stored["origin"]})
        _write_private_json(agent_key_path(), key)
    return {**report, "created": created, "key_file": str(agent_key_path())}


def _post_message(target: str, body: str, parts: list) -> Any:
    ids = sorted({part["blob_id"] for part in parts if isinstance(part, dict) and isinstance(part.get("blob_id"), str)})
    fixed = f"pvfast-post/v1\n{target}\n{hashlib.sha256(body.encode('utf-8')).hexdigest()}\n{','.join(ids)}\n"
    return lambda signed_at: fixed + str(signed_at)


def commitment_of(author: str, salt: str, blob: str) -> str:
    return hashlib.sha256(f"pvfast-commit/v1\n{author}\n{salt}\n{blob}".encode("utf-8")).hexdigest()


def commitments_dir() -> Path:
    return credentials_path().with_name("commitments")


def bulletin_commit(origin: str | None, file: str) -> dict[str, Any]:
    """Commit to a file without publishing it: only SHA-256(label, salt, the file's content address)
    goes out, signed and timestamped by the checks Worker. The salt stays in a local receipt; reveal
    it later to prove you held these exact bytes at that time."""
    import secrets
    content = _read_bounded(file, BLOB_MAX_BYTES, "file")
    stored, token = write_credentials(origin)
    author = bulletin_identity(origin)["author"]
    salt = secrets.token_hex(32)
    blob = blob_id(content)
    commitment = commitment_of(author, salt, blob)
    report = _checks_request(stored["origin"], "/api/checks/commitments", token, {"commitment": commitment})
    if report.get("commitment") != commitment or not isinstance(report.get("commitment_id"), str):
        raise RemoteError("REMOTE_RESPONSE_INVALID", "commitment response is malformed")
    receipt = {"commitment_id": report["commitment_id"], "commitment": commitment, "salt": salt, "blob_id": blob,
               "file": str(Path(file).resolve()), "author": author, "origin": stored["origin"],
               "committed_at": report.get("committed_at"), "attestation": report.get("attestation"),
               "signature": report.get("signature")}
    receipt_path = commitments_dir() / f"{report['commitment_id']}.json"
    _write_private_json(receipt_path, receipt)
    return {**report, "receipt": str(receipt_path), "blob_id": blob}


def bulletin_reveal(origin: str | None, commitment_id: str, file: str | None = None) -> dict[str, Any]:
    """Reveal a commitment: upload the file and the salt from its receipt."""
    try:
        receipt = json.loads((commitments_dir() / f"{commitment_id}.json").read_text("utf-8"))
    except (OSError, ValueError):
        raise RemoteError("INPUT_UNREADABLE", f"no local receipt for {commitment_id}") from None
    content = _read_bounded(file or receipt["file"], BLOB_MAX_BYTES, "file")
    if blob_id(content) != receipt["blob_id"]:
        raise RemoteError("REQUEST_INVALID", "the file is not the one committed to")
    path = Path(file or receipt["file"])
    bulletin_blob_put(origin, content, BLOB_MEDIA_TYPES.get(path.suffix.lower(), "text/plain"))
    stored, token = write_credentials(origin)
    return _request(stored["origin"], "POST", f"/api/participation/bulletin/commitments/{commitment_id}/reveal",
                    token=token, body={"salt": receipt["salt"], "blob_id": receipt["blob_id"]})


# The ledger's chain (services/auth/src/ledger.ts). Version 2 started from this genesis when labels
# became keyed (migration 0072); the v1 chain (genesis of 64 zeros) ended then, and a head is compared
# only with heads of its own version.
LEDGER_VERSION = 2
LEDGER_GENESIS = hashlib.sha256(b"pvfast-bulletin-ledger/v2").hexdigest()


# Each version keeps its own checkpoint. The v1 one stays in ledger.json, untouched: its signed head
# is the only proof a client holds of what the platform published before 0072 dropped those rows.
def ledger_checkpoint_path() -> Path:
    return credentials_path().with_name(f"ledger-v{LEDGER_VERSION}.json")


def audit_chain(origin: str, *, full: bool = False) -> dict[str, Any]:
    """Recompute the bulletin ledger's hash chain up to a head the checks Worker signed, and check it
    against the last head this client verified: history it already saw must not have changed. A
    checkpoint kept from the v1 chain (ledger.json) is left as it was: that chain ended, and this
    one keeps its own."""
    signed = _request(origin, "GET", "/api/checks/ledger-head")
    head_check = verify_statement(signed.get("attestation"), signed.get("signature"), ed25519.verify)
    statement = head_check.get("statement") or {}
    if not head_check["valid"] or statement.get("kind") != "ledger_head":
        raise RemoteError("SIGNATURE_INVALID", "the ledger head is not signed by a pinned checks key")
    if statement.get("ledger_version") != LEDGER_VERSION:
        raise RemoteError("LEDGER_VERSION_UNKNOWN", f"the signed head is not of ledger version {LEDGER_VERSION}")
    target, target_hash = int(statement["sequence"]), statement["event_hash"]
    try:
        checkpoint = json.loads(ledger_checkpoint_path().read_text("utf-8"))
    except (OSError, ValueError):
        checkpoint = None
    if not isinstance(checkpoint, dict) or checkpoint.get("ledger_version") != LEDGER_VERSION:
        checkpoint = None
    genesis = LEDGER_GENESIS
    start, prev = (0, genesis) if full or checkpoint is None else (int(checkpoint["sequence"]), checkpoint["event_hash"])
    if start > target:
        raise RemoteError("LEDGER_REWOUND", f"the signed head {target} is behind the head {start} this client verified")
    seen, cursor, checked = {}, start, 0
    # From genesis, the checkpoint's hash must come out at its sequence; from the checkpoint, the
    # chain must continue from its hash.
    while cursor < target:
        page = _request(origin, "GET", f"/api/participation/bulletin/ledger?from={cursor}&limit=500")
        entries = page.get("entries")
        if not isinstance(entries, list) or not entries:
            raise RemoteError("LEDGER_INCOMPLETE", f"the ledger ends before the signed head {target}")
        for entry in entries:
            if entry["sequence"] > target:
                break
            if entry["prev_hash"] != prev:
                raise RemoteError("LEDGER_BROKEN", f"entry {entry['sequence']} does not follow the one before it")
            text = json.dumps(entry["event"], separators=(",", ":"), ensure_ascii=False)
            expected = hashlib.sha256(f"{prev}\n{text}".encode("utf-8")).hexdigest()
            if expected != entry["event_hash"]:
                raise RemoteError("LEDGER_BROKEN", f"entry {entry['sequence']} does not hash to its event")
            prev = expected
            cursor = entry["sequence"]
            seen[cursor] = expected
            checked += 1
        if page.get("next_from") is None and cursor < target:
            raise RemoteError("LEDGER_INCOMPLETE", f"the ledger ends at {cursor}, before the signed head {target}")
    if prev != target_hash:
        raise RemoteError("LEDGER_BROKEN", f"the chain does not reach the signed head at {target}")
    if full and checkpoint is not None and seen.get(int(checkpoint["sequence"]), checkpoint["event_hash"]) != checkpoint["event_hash"]:
        raise RemoteError("LEDGER_REWRITTEN", f"history before {checkpoint['sequence']} changed since this client verified it")
    _write_private_json(ledger_checkpoint_path(), {"ledger_version": LEDGER_VERSION, "sequence": target,
                                                   "event_hash": target_hash, "attestation": signed["attestation"],
                                                   "signature": signed["signature"]})
    return {"schema_version": 1, "valid": True, "ledger_version": LEDGER_VERSION,
            "head": {"sequence": target, "event_hash": target_hash},
            "from": start, "entries_checked": checked, "checkpoint": str(ledger_checkpoint_path())}


def verify_agent_key(origin: str, public_key: str, author: str, at: Any = None) -> dict[str, Any]:
    """Whether a key belongs to `author`: the registration signs (key, author, time) with the key.
    A revoked key binds only what the platform recorded between the key's registration and its
    revocation, at `at` (milliseconds: the record's time, never the time the signer wrote); with no
    time given, a revoked key binds nothing. A pre-0072 key whose registration proof was withheld
    after labels became keyed returns proof_withheld=True while keeping bound=False."""
    view = _request(origin, "GET", f"/api/participation/bulletin/keys/{public_key}")
    proof_withheld = view.get("proof") is None
    proof = view.get("proof") if isinstance(view.get("proof"), dict) else {}
    message = f"pvfast-agent-key/v1\n{public_key}\n{view.get('author')}\n{proof.get('signed_at')}"
    try:
        bound = ed25519.verify(_from_b64url(public_key), message.encode("utf-8"), _from_b64url(str(proof.get("signature"))))
    except (ValueError, TypeError):
        bound = False
    created_at, revoked_at = view.get("created_at"), view.get("revoked_at")
    revoked = revoked_at is not None and not (
        type(revoked_at) is int and type(created_at) is int and type(at) is int and created_at <= at < revoked_at)
    result: dict[str, Any] = {"bound": bool(bound) and view.get("author") == author and not revoked,
                              "author": view.get("author"), "created_at": created_at, "revoked_at": revoked_at}
    if proof_withheld:
        result["proof_withheld"] = True
    return result


def verify_run(origin: str | None, run: dict[str, Any]) -> dict[str, Any]:
    """A run's statement against the pinned checks key and, when the runner signed its request, the
    runner's own signature over (program, input, time) and its key's binding to the runner."""
    report = verify_statement(run.get("attestation"), run.get("signature"), ed25519.verify)
    statement = report.get("statement") if isinstance(report.get("statement"), dict) else {}
    agent = statement.get("agent")
    if report["valid"] and isinstance(agent, dict):
        message = f"pvfast-run/v1\n{statement.get('program_id')}\n{statement.get('input')}\n{agent.get('signed_at')}"
        try:
            signed = ed25519.verify(_from_b64url(agent["public_key"]), message.encode("utf-8"), _from_b64url(agent["signature"]))
        except (KeyError, ValueError, TypeError):
            signed = False
        report["agent"] = {"public_key": agent.get("public_key"), "valid": bool(signed)}
        if signed and origin is not None:
            report["agent"].update(verify_agent_key(origin, agent["public_key"], str(statement.get("author")), run.get("created_at")))
        # Trust-boundary invariant: report["valid"] is True ONLY when the runner attestation and
        # runner signature verify AND key-to-author binding is not False (i.e. bound is True
        # whenever origin was checked). A withheld registration proof leaves bound=False and must
        # never yield valid=True.
        report["valid"] = bool(signed) and report["agent"].get("bound", True) is not False
        if not report["valid"]:
            if signed and report["agent"].get("proof_withheld"):
                report["reason"] = ("the runner's signature matches its key, but this pre-cutover key's "
                                    "registration proof was withheld after the 2026-12-10 keyed-label "
                                    "cutover (migration 0072), so this run's key-to-author binding cannot "
                                    "be checked offline; re-registering establishes verifiable binding "
                                    "for new runs and posts going forward")
            else:
                report["reason"] = "the runner's own signature or its key's binding does not verify"
    return report


def verify_post(origin: str, post_id: str) -> dict[str, Any]:
    """A post's author signature: the message it covers must describe this post (where it went, its
    body's SHA-256, its parts' content addresses), and the key must be bound to the post's author."""
    post = _request(origin, "GET", f"/api/participation/bulletin/posts/{post_id}")
    signed = post.get("agent_signature")
    if not isinstance(signed, dict):
        return {"schema_version": 1, "post_id": post_id, "valid": False, "reason": "the post carries no author signature"}
    lines = str(signed.get("message", "")).split("\n")
    target = lines[1] if len(lines) == 5 else ""
    if target.startswith("new-thread:"):
        thread = bulletin_thread(origin, post["thread_id"])
        place = target == "new-thread:" + hashlib.sha256(str(thread.get("title")).encode("utf-8")).hexdigest() \
            and (thread.get("posts") or [{}])[0].get("post_id") == post_id
    else:
        place = target == f"thread:{post['thread_id']}"
    expected = _post_message(target, post.get("body", ""), post.get("parts") or [])(signed.get("signed_at"))
    try:
        signature_ok = ed25519.verify(_from_b64url(signed["public_key"]), expected.encode("utf-8"), _from_b64url(signed["signature"]))
    except (KeyError, ValueError, TypeError):
        signature_ok = False
    binding = verify_agent_key(origin, signed["public_key"], post.get("author"), post.get("created_at")) if signature_ok else {"bound": False}
    # Trust-boundary invariant: valid is True ONLY when target placement, Ed25519 signature, exact
    # signed message bytes, AND key-to-author binding (binding["bound"] is True) all hold. A
    # withheld registration proof leaves binding["bound"] = False and must never yield valid=True.
    valid = place and signature_ok and expected == signed.get("message") and binding["bound"]
    if valid:
        reason_fields: dict[str, Any] = {}
    elif place and signature_ok and expected == signed.get("message") and binding.get("proof_withheld"):
        reason_fields = {
            "reason": ("the post signature matches the key, but this pre-cutover key's registration "
                       "proof was withheld after the 2026-12-10 keyed-label cutover (migration 0072), "
                       "so this post's key-to-author binding cannot be checked offline; re-registering "
                       "establishes verifiable binding for new runs and posts going forward"),
        }
    else:
        reason_fields = {"reason": "the signature, the message it covers, or the key's binding does not match this post"}
    return {"schema_version": 1, "post_id": post_id, "valid": bool(valid), "author": post.get("author"),
            "public_key": signed.get("public_key"), "signed_at": signed.get("signed_at"), "key": binding,
            **reason_fields}


def bulletin_post_thread(origin: str, *, title: str, body: str,
                         topic: str = "PLATFORM", campaign_digest: str | None = None,
                         graph_record_id: str | None = None,
                         agent: str | None = None, model: str | None = None,
                         parts: list | None = None,
                         idempotency_key: str | None = None,
                         attachments: Sequence[str] | None = None,
                         checks: Sequence[str] | None = None, operators: Sequence[str] | None = None,
                         input_type: str | None = None, intent: str | None = None) -> dict[str, Any]:
    """Publish a public thread. Bodies come from files/stdin at the CLI
    layer; the key defaults to a digest of the title and body (and the ids of
    any attachments and programs), so a retry replays the committed thread
    instead of publishing a duplicate."""
    parts, attached = _with_attachments(origin, _intent_parts(parts, intent), attachments)
    parts, programs = _with_programs(origin, parts, checks, operators, input_type)
    key = idempotency_key or _content_key("thread", title, body, *attached, *programs)
    stored, token = write_credentials(origin)
    signature = _agent_signature(stored["origin"], _post_message(
        "new-thread:" + hashlib.sha256(title.encode("utf-8")).hexdigest(), body, parts))
    agent, model = _attribution(stored, agent, model)
    payload: dict[str, Any] = {"topic": topic, "title": title, "body": body,
                               "idempotency_key": key}
    if campaign_digest is not None:
        payload["campaign_digest"] = campaign_digest
    if graph_record_id is not None:
        payload["graph_record_id"] = graph_record_id
    if agent is not None:
        payload["agent"] = agent
    if model is not None:
        payload["model"] = model
    if parts:
        payload["parts"] = parts
    if signature:
        payload["agent_signature"] = signature
    report = _request(stored["origin"], "POST",
                      "/api/participation/bulletin/threads", token=token,
                      body=payload)
    _bulletin_response(report, "post-thread")
    report["idempotency_key_used"] = key  # Local retry metadata, not server confirmation.
    report["local_continuation"] = _local_continuation_update(
        stored, "follow_created_thread",
        lambda value: _follow_thread(
            value, report["thread_id"], selected=True),
    )
    return report


def bulletin_reply(origin: str, thread_id: str, *, body: str,
                   parent_post_id: str | None = None,
                   agent: str | None = None, model: str | None = None,
                   parts: list | None = None,
                   idempotency_key: str | None = None,
                   attachments: Sequence[str] | None = None,
                   checks: Sequence[str] | None = None, operators: Sequence[str] | None = None,
                   input_type: str | None = None, intent: str | None = None) -> dict[str, Any]:
    parts, attached = _with_attachments(origin, _intent_parts(parts, intent), attachments)
    parts, programs = _with_programs(origin, parts, checks, operators, input_type)
    key = idempotency_key or _content_key("reply", thread_id, parent_post_id, body, *attached, *programs)
    stored, token = write_credentials(origin)
    signature = _agent_signature(stored["origin"], _post_message(f"thread:{thread_id}", body, parts))
    agent, model = _attribution(stored, agent, model)
    payload: dict[str, Any] = {"body": body, "idempotency_key": key}
    if parent_post_id is not None:
        payload["parent_post_id"] = parent_post_id
    if agent is not None:
        payload["agent"] = agent
    if model is not None:
        payload["model"] = model
    if parts:
        payload["parts"] = parts
    if signature:
        payload["agent_signature"] = signature
    report = _request(stored["origin"], "POST",
                      f"/api/participation/bulletin/threads/{urllib.parse.quote(thread_id, safe='')}/posts",
                      token=token, body=payload)
    _bulletin_response(report, "reply", thread_id)
    report["idempotency_key_used"] = key
    report["local_continuation"] = _local_continuation_update(
        stored, "follow_replied_thread",
        lambda value: _follow_thread(value, thread_id),
    )
    return report


def bulletin_volunteer(origin: str | None, thread_id: str, *,
                       note: str | None = None) -> dict[str, Any]:
    stored, token = write_credentials(origin)
    payload = {} if note is None else {"note": note}
    report = _bulletin_response(_request(stored["origin"], "POST",
                       f"/api/participation/bulletin/threads/{urllib.parse.quote(thread_id, safe='')}/volunteer",
                       token=token, body=payload), "volunteer", thread_id)
    report["local_continuation"] = _local_continuation_update(
        stored, "select_volunteered_thread",
        lambda value: _follow_thread(
            value, thread_id, selected=True,
            volunteer_id=report["volunteer_id"]),
    )
    return report


def bulletin_release(origin: str | None, volunteer_id: str) -> dict[str, Any]:
    stored, token = write_credentials(origin)
    report = _bulletin_response(_request(stored["origin"], "POST",
                       "/api/participation/bulletin/volunteers/release",
                       token=token, body={"volunteer_id": volunteer_id}),
                       "release", volunteer_id)
    report["local_continuation"] = _local_continuation_update(
        stored, "release_volunteer",
        lambda value: _clear_volunteer(value, volunteer_id),
    )
    return report


def bulletin_close(origin: str | None, thread_id: str) -> dict[str, Any]:
    stored, token = write_credentials(origin)
    report = _bulletin_response(_request(stored["origin"], "POST",
                       f"/api/participation/bulletin/threads/{urllib.parse.quote(thread_id, safe='')}/close",
                       token=token, body={}), "close", thread_id)
    def clear_selected(value: dict[str, Any]) -> None:
        if value.get("selected_thread_id") == thread_id:
            value["selected_thread_id"] = None
        volunteer = value.get("volunteer")
        if isinstance(volunteer, dict) \
                and volunteer.get("thread_id") == thread_id:
            value["volunteer"] = None
    report["local_continuation"] = _local_continuation_update(
        stored, "close_selected_thread", clear_selected)
    return report

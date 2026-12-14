from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import json
import os
import re
import stat
from pathlib import Path
from typing import Any, Mapping, Sequence

from .research_graph import (
    RECORD_TYPES,
    VOCABULARY_V2,
    record_actor_id,
    reproduction_is_independent,
)


IDENTITY_SCHEMA_VERSION = 2
LEGACY_IDENTITY_SCHEMA_VERSION = 1
PEOPLE_SCHEMA_VERSION = 1
ATTRIBUTION_SCHEMA_VERSION = 1
VERIFICATION_EVENT_SCHEMA_VERSION = 1
VERIFICATION_AUTHORITY_KEY_BYTES = 32
MAX_IDENTITY_BYTES = 2 * 1024 * 1024
MAX_IDENTITIES = 10_000
ASSURANCE_LEVELS = frozenset({"SELF_REPORTED", "GITHUB_VERIFIED"})
CONTRIBUTION_ROLES = frozenset(
    {
        "CONCEPTUALIZER",
        "EXPLORER",
        "OPTIMIZER",
        "FALSIFIER",
        "REPRODUCER",
        "REVIEWER",
        "STEWARD",
    }
)
HANDOFF_STATES = frozenset(
    {
        "OFFER_PENDING",
        "PARTICIPANT_DECLINED",
        "PARTICIPANT_OPENED",
        "PROJECT_AUTHORIZED_TO_OPEN",
    }
)
SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$")
GITHUB_LOGIN_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
RFC3339_UTC_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$"
)
DISPLAY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 .,'_()/-]{0,95}$")

IDENTITY_KEYS = {
    "schema_version",
    "contributor_id",
    "actor_ids",
    "display_name",
    "assurance",
    "github",
    "consent",
    "git_name",
    "verification",
    "admitted_at",
    "record_digest",
}
SCOPED_IDENTITY_KEYS = IDENTITY_KEYS | {"contribution_bindings"}


class AttributionError(ValueError):
    pass


def canonical_json_bytes(value: Any) -> bytes:
    return (
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        + "\n"
    ).encode("ascii")


def _domain_digest(domain: str, value: Any) -> str:
    digest = hashlib.sha256()
    digest.update(domain.encode("ascii"))
    digest.update(b"\0")
    digest.update(canonical_json_bytes(value))
    return digest.hexdigest()


def _exact_object(value: Any, keys: set[str], context: str) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != keys:
        actual = sorted(value) if isinstance(value, dict) else type(value).__name__
        raise AttributionError(f"{context} keys mismatch: {actual}")
    return value


def _safe_text(
    value: Any, context: str, maximum: int, *, allow_newlines: bool = False
) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > maximum:
        raise AttributionError(f"invalid {context}")
    if any(
        (ord(character) < 32 and not (allow_newlines and character == "\n"))
        or ord(character) == 127
        for character in value
    ):
        raise AttributionError(f"{context} contains control characters")
    return value


def _safe_id(value: Any, context: str) -> str:
    if not isinstance(value, str) or SAFE_ID_RE.fullmatch(value) is None:
        raise AttributionError(f"invalid {context}")
    return value


def _sha256(value: Any, context: str) -> str:
    if not isinstance(value, str) or SHA256_RE.fullmatch(value) is None:
        raise AttributionError(f"invalid {context}")
    return value


def _timestamp(value: Any, context: str) -> str:
    if not isinstance(value, str) or RFC3339_UTC_RE.fullmatch(value) is None:
        raise AttributionError(f"invalid {context}")
    try:
        parsed = dt.datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise AttributionError(f"invalid {context}") from exc
    if parsed.tzinfo != dt.timezone.utc:
        raise AttributionError(f"invalid {context}")
    return value


def _timestamp_value(value: Any, context: str) -> dt.datetime:
    canonical = _timestamp(value, context)
    return dt.datetime.fromisoformat(canonical[:-1] + "+00:00")


def contributor_record_digest(record: dict[str, Any]) -> str:
    material = dict(record)
    material.pop("record_digest", None)
    return _domain_digest("provably.fast/contributor-identity/v1", material)


def _verification_authority_key(value: bytes) -> bytes:
    if (
        not isinstance(value, bytes)
        or len(value) != VERIFICATION_AUTHORITY_KEY_BYTES
        or value == b"\0" * VERIFICATION_AUTHORITY_KEY_BYTES
    ):
        raise AttributionError("invalid GitHub verification authority key")
    return value


def load_verification_authority_key(path: Path) -> bytes:
    try:
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        try:
            metadata = os.fstat(descriptor)
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_mode & 0o077:
                raise AttributionError(
                    "GitHub verification authority key must be a private regular file"
                )
            value = os.read(descriptor, VERIFICATION_AUTHORITY_KEY_BYTES + 1)
        finally:
            os.close(descriptor)
    except OSError as exc:
        raise AttributionError("cannot read GitHub verification authority key") from exc
    return _verification_authority_key(value)


def _github_verification_material(
    github: dict[str, Any], verified_at: str
) -> dict[str, Any]:
    return {
        "schema_version": VERIFICATION_EVENT_SCHEMA_VERSION,
        "method": "GITHUB_OAUTH",
        "github": dict(github),
        "verified_at": verified_at,
    }


def _github_verification_mac(
    github: dict[str, Any], verified_at: str, authority_key: bytes
) -> str:
    # Security assumption: HMAC-SHA-256 is unforgeable while this evaluator-owned
    # authority key remains secret and unique to this purpose. The alpha does
    # not implement transparent key rotation; its lifecycle is documented.
    message = (
        b"provably.fast/github-verification-event-mac/v1\0"
        + canonical_json_bytes(_github_verification_material(github, verified_at))
    )
    return hmac.new(
        _verification_authority_key(authority_key), message, hashlib.sha256
    ).hexdigest()


def github_verification_evidence_digest(
    github: dict[str, Any], verified_at: str, authority_key: bytes
) -> str:
    material = _github_verification_material(github, verified_at)
    material["event_mac"] = _github_verification_mac(
        github, verified_at, authority_key
    )
    return _domain_digest("provably.fast/github-verification-event/v1", material)


def make_github_verification_event(
    github: dict[str, Any], verified_at: str, authority_key: bytes
) -> dict[str, Any]:
    event = _github_verification_material(github, verified_at)
    event["event_mac"] = _github_verification_mac(
        github, verified_at, authority_key
    )
    event["event_digest"] = _domain_digest(
        "provably.fast/github-verification-event/v1",
        {key: value for key, value in event.items() if key != "event_digest"},
    )
    return validate_github_verification_event(event, authority_key)


def validate_github_verification_event(
    event: Any, authority_key: bytes
) -> dict[str, Any]:
    # Invariant on return: the event has the sole supported schema and method,
    # canonical GitHub identity and timestamp, an evaluator-authenticated MAC,
    # and the matching domain-separated content digest.
    row = _exact_object(
        event,
        {
            "schema_version",
            "method",
            "github",
            "verified_at",
            "event_mac",
            "event_digest",
        },
        "GitHub verification event",
    )
    if row["schema_version"] != VERIFICATION_EVENT_SCHEMA_VERSION:
        raise AttributionError("unsupported GitHub verification event schema")
    if row["method"] != "GITHUB_OAUTH":
        raise AttributionError("unsupported GitHub verification event method")
    github = _exact_object(row["github"], {"login", "user_id"}, "GitHub identity")
    login = github["login"]
    if (
        not isinstance(login, str)
        or login != login.lower()
        or GITHUB_LOGIN_RE.fullmatch(login) is None
        or not isinstance(github["user_id"], int)
        or isinstance(github["user_id"], bool)
        or github["user_id"] <= 0
    ):
        raise AttributionError("invalid GitHub verification identity")
    _timestamp(row["verified_at"], "GitHub verification event time")
    _sha256(row["event_mac"], "GitHub verification event MAC")
    expected_mac = _github_verification_mac(
        github, row["verified_at"], authority_key
    )
    if not hmac.compare_digest(row["event_mac"], expected_mac):
        raise AttributionError("GitHub verification event authentication failed")
    expected_digest = _domain_digest(
        "provably.fast/github-verification-event/v1",
        {key: value for key, value in row.items() if key != "event_digest"},
    )
    if row["event_digest"] != expected_digest:
        raise AttributionError("GitHub verification event digest mismatch")
    return row


def load_github_verification_events(
    path: Path, authority_key: bytes
) -> list[dict[str, Any]]:
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise AttributionError("cannot read GitHub verification events") from exc
    if len(raw) > MAX_IDENTITY_BYTES:
        raise AttributionError("GitHub verification events exceed their byte limit")
    try:
        lines = raw.decode("ascii").splitlines()
    except UnicodeDecodeError as exc:
        raise AttributionError("GitHub verification events must be canonical ASCII JSONL") from exc
    events: list[dict[str, Any]] = []
    seen_digests: set[str] = set()
    for line in lines:
        if not line:
            continue
        if len(events) >= MAX_IDENTITIES:
            raise AttributionError("too many GitHub verification events")
        try:
            parsed = json.loads(line)
        except json.JSONDecodeError as exc:
            raise AttributionError("invalid GitHub verification event JSONL") from exc
        event = validate_github_verification_event(parsed, authority_key)
        if canonical_json_bytes(event).rstrip(b"\n") != line.encode("ascii"):
            raise AttributionError("GitHub verification event is not canonical JSON")
        # Multiple contributions may reuse one retained OAuth observation.
        # Canonical authenticated duplicates collapse to the same event.
        if event["event_digest"] not in seen_digests:
            events.append(event)
            seen_digests.add(event["event_digest"])
    return events


def validate_contributor(record: Any) -> dict[str, Any]:
    # Schema v1 consent is legacy and actor-global. Schema v2 consent is valid
    # only for each exact record and patch in contribution_bindings.
    if not isinstance(record, dict):
        raise AttributionError("contributor identity keys mismatch")
    schema_version = record.get("schema_version")
    expected_keys = (
        IDENTITY_KEYS
        if schema_version == LEGACY_IDENTITY_SCHEMA_VERSION
        else SCOPED_IDENTITY_KEYS
    )
    row = _exact_object(record, expected_keys, "contributor identity")
    if schema_version not in {
        LEGACY_IDENTITY_SCHEMA_VERSION,
        IDENTITY_SCHEMA_VERSION,
    }:
        raise AttributionError("unsupported contributor identity schema")
    _safe_id(row["contributor_id"], "contributor_id")
    actors = row["actor_ids"]
    if (
        not isinstance(actors, list)
        or not actors
        or len(actors) > 32
        or len(set(actors)) != len(actors)
    ):
        raise AttributionError("invalid contributor actor_ids")
    for actor in actors:
        _safe_id(actor, "contributor actor_id")
    if schema_version == IDENTITY_SCHEMA_VERSION:
        bindings = row["contribution_bindings"]
        if (
            not isinstance(bindings, list)
            or not bindings
            or len(bindings) > 64
        ):
            raise AttributionError("invalid contributor contribution bindings")
        seen_record_ids: set[str] = set()
        for binding in bindings:
            binding = _exact_object(
                binding,
                {"record_id", "patch_digest", "public_profile", "git_credit"},
                "contributor contribution binding",
            )
            record_id = _safe_id(
                binding["record_id"], "contribution record_id"
            )
            _sha256(binding["patch_digest"], "contribution patch digest")
            if record_id in seen_record_ids:
                raise AttributionError("duplicate contributor contribution binding")
            if not isinstance(binding["public_profile"], bool) or not isinstance(
                binding["git_credit"], bool
            ):
                raise AttributionError("contribution binding consent must be boolean")
            seen_record_ids.add(record_id)
    if not isinstance(row["display_name"], str) or DISPLAY_RE.fullmatch(row["display_name"]) is None:
        raise AttributionError("invalid contributor display_name")
    if row["assurance"] not in ASSURANCE_LEVELS:
        raise AttributionError("unknown contributor assurance")
    if (
        schema_version == IDENTITY_SCHEMA_VERSION
        and row["assurance"] != "GITHUB_VERIFIED"
    ):
        raise AttributionError("scoped contributor identity must be GitHub verified")
    consent = _exact_object(
        row["consent"], {"public_profile", "git_credit"}, "contributor consent"
    )
    if not all(isinstance(consent[key], bool) for key in consent):
        raise AttributionError("contributor consent must be boolean")
    _timestamp(row["admitted_at"], "contributor admitted_at")

    verification = row["verification"]
    if row["assurance"] == "SELF_REPORTED":
        if row["verification"] is not None:
            raise AttributionError("self-reported identity cannot carry verification")
        if consent["git_credit"]:
            raise AttributionError("self-reported identity cannot consent to generated Git credit")
    else:
        verification = _exact_object(
            verification,
            {"method", "verified_at", "evidence_digest"},
            "GitHub verification",
        )
        if verification["method"] != "GITHUB_OAUTH":
            raise AttributionError("unsupported GitHub verification method")
        _timestamp(verification["verified_at"], "GitHub verification time")
        _sha256(verification["evidence_digest"], "GitHub verification evidence")

    github = row["github"]
    if github is not None:
        github = _exact_object(github, {"login", "user_id"}, "GitHub identity")
        login = github["login"]
        if (
            not isinstance(login, str)
            or login != login.lower()
            or GITHUB_LOGIN_RE.fullmatch(login) is None
        ):
            raise AttributionError("invalid canonical GitHub login")
        if not isinstance(github["user_id"], int) or isinstance(github["user_id"], bool) or github["user_id"] <= 0:
            raise AttributionError("invalid GitHub user id")
    if row["assurance"] == "GITHUB_VERIFIED" and github is None:
        raise AttributionError("verified identity requires GitHub login and user id")
    if row["git_name"] is not None and (
        not isinstance(row["git_name"], str)
        or DISPLAY_RE.fullmatch(row["git_name"]) is None
    ):
        raise AttributionError("invalid Git attribution name")
    if consent["git_credit"] and (github is None or row["git_name"] is None):
        raise AttributionError("Git credit requires verified GitHub identity and Git name")
    expected_digest = contributor_record_digest(row)
    if row["record_digest"] != expected_digest:
        raise AttributionError("contributor identity digest mismatch")
    return row


def validate_contributor_set(
    identities: Sequence[dict[str, Any]],
) -> list[dict[str, Any]]:
    rows = [validate_contributor(row) for row in identities]
    try:
        if len(rows) > MAX_IDENTITIES:
            raise AttributionError("contributor registry exceeds its record limit")
    except TypeError as exc:
        raise AttributionError("invalid contributor registry") from exc
    grouped: dict[str, list[dict[str, Any]]] = {}
    legacy: list[dict[str, Any]] = []
    for row in rows:
        if row["schema_version"] == LEGACY_IDENTITY_SCHEMA_VERSION:
            legacy.append(row)
        else:
            grouped.setdefault(row["contributor_id"], []).append(row)
    merged: list[dict[str, Any]] = []
    for contributor_id, group in grouped.items():
        reference = group[0]
        if any(
            item["assurance"] != "GITHUB_VERIFIED"
            or item["github"]["user_id"] != reference["github"]["user_id"]
            or item["actor_ids"] != reference["actor_ids"]
            for item in group
        ):
            raise AttributionError("incompatible scoped contributor identities")
        bindings: dict[str, dict[str, Any]] = {}
        for item in group:
            for binding in item["contribution_bindings"]:
                prior = bindings.get(binding["record_id"])
                if prior is not None and prior != binding:
                    raise AttributionError("conflicting scoped contribution binding")
                bindings[binding["record_id"]] = binding
        ordered_bindings = [bindings[key] for key in sorted(bindings)]
        public_profile = any(
            item["public_profile"] for item in ordered_bindings
        )
        git_credit = any(item["git_credit"] for item in ordered_bindings)
        public_rows = [
            item
            for item in group
            if any(
                binding["public_profile"]
                for binding in item["contribution_bindings"]
            )
        ]
        visible_rows = public_rows or group
        newest_verification = max(
            _timestamp_value(
                item["verification"]["verified_at"],
                "GitHub verification time",
            )
            for item in visible_rows
        )
        newest_rows = [
            item for item in visible_rows
            if _timestamp_value(
                item["verification"]["verified_at"],
                "GitHub verification time",
            ) == newest_verification
        ]
        # The imported identity schema does not retain the OAuth observation
        # sequence. Equal-time observations may merge only when their public
        # identity metadata agrees; otherwise recency is ambiguous and credit
        # fails closed instead of selecting by an unrelated content digest.
        newest_identities = {
            (
                item["display_name"],
                item["github"]["login"],
                item["verification"]["evidence_digest"],
            )
            for item in newest_rows
        }
        if len(newest_identities) != 1:
            raise AttributionError("ambiguous newest GitHub identity")
        latest = max(newest_rows, key=lambda item: item["record_digest"])
        merged.append(
            make_contributor_record(
                contributor_id=contributor_id,
                actor_ids=list(latest["actor_ids"]),
                display_name=latest["display_name"],
                assurance=latest["assurance"],
                github=dict(latest["github"]),
                public_profile=public_profile,
                git_credit=git_credit,
                git_name=latest["github"]["login"] if git_credit else None,
                verification=dict(latest["verification"]),
                admitted_at=latest["admitted_at"],
                contribution_bindings=ordered_bindings,
            )
        )
    rows = [*legacy, *merged]
    contributor_ids: set[str] = set()
    actor_ids: set[str] = set()
    github_ids: set[int] = set()
    github_logins: set[str] = set()
    for row in rows:
        if row["contributor_id"] in contributor_ids:
            raise AttributionError("duplicate contributor identity")
        contributor_ids.add(row["contributor_id"])
        overlap = actor_ids.intersection(row["actor_ids"])
        if overlap:
            raise AttributionError("actor is attributed to multiple contributors")
        actor_ids.update(row["actor_ids"])
        # Public-identity uniqueness invariant: every published GitHub login
        # and immutable user id names at most one public profile, regardless of
        # assurance. Private records do not enter the public namespace and
        # therefore cannot suppress an otherwise valid public profile.
        if row["consent"]["public_profile"] and row["github"] is not None:
            user_id = row["github"]["user_id"]
            login = row["github"]["login"]
            if user_id in github_ids or login in github_logins:
                raise AttributionError("duplicate public GitHub identity")
            github_ids.add(user_id)
            github_logins.add(login)
    return rows


def load_contributors(path: Path) -> list[dict[str, Any]]:
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise AttributionError("cannot read contributor registry") from exc
    if len(raw) > MAX_IDENTITY_BYTES:
        raise AttributionError("contributor registry exceeds its byte limit")
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise AttributionError("contributor registry must be canonical ASCII JSONL") from exc
    rows: list[dict[str, Any]] = []
    for line in text.splitlines():
        if not line:
            continue
        if len(rows) >= MAX_IDENTITIES:
            raise AttributionError("contributor registry exceeds its record limit")
        try:
            decoded = json.loads(line)
        except json.JSONDecodeError as exc:
            raise AttributionError("invalid contributor registry JSON") from exc
        if canonical_json_bytes(decoded).decode("ascii").rstrip("\n") != line:
            raise AttributionError("contributor registry is not canonical JSONL")
        rows.append(decoded)
    return validate_contributor_set(rows)


def make_contributor_record(
    *,
    contributor_id: str,
    actor_ids: list[str],
    display_name: str,
    assurance: str,
    github: dict[str, Any] | None,
    public_profile: bool,
    git_credit: bool,
    git_name: str | None,
    verification: dict[str, Any] | None,
    admitted_at: str,
    contribution_bindings: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    record = {
        "schema_version": (
            LEGACY_IDENTITY_SCHEMA_VERSION
            if contribution_bindings is None
            else IDENTITY_SCHEMA_VERSION
        ),
        "contributor_id": contributor_id,
        "actor_ids": actor_ids,
        "display_name": display_name,
        "assurance": assurance,
        "github": github,
        "consent": {"public_profile": public_profile, "git_credit": git_credit},
        "git_name": git_name,
        "verification": verification,
        "admitted_at": admitted_at,
        "record_digest": "",
    }
    if contribution_bindings is not None:
        record["contribution_bindings"] = contribution_bindings
    record["record_digest"] = contributor_record_digest(record)
    return validate_contributor(record)


def _contribution_role(record: dict[str, Any]) -> str:
    record_type = record["record_type"]
    author_role = record["author"]["role"]
    if record_type in {"HUMAN_SEED", "HUMAN_INTERVENTION"}:
        return "CONCEPTUALIZER"
    if record_type == "LEAD":
        return "FALSIFIER" if author_role == "ADVERSARIAL_FALSIFIER" else "EXPLORER"
    if record_type == "EXPERIMENT":
        return "FALSIFIER" if author_role == "ADVERSARIAL_FALSIFIER" else "OPTIMIZER"
    if record_type == "REPRODUCTION":
        return "REPRODUCER"
    if record_type == "FINALIST_HANDOFF":
        return "REVIEWER"
    if record_type == "MEMORY_CAPSULE":
        return "STEWARD"
    raise AttributionError("research record has no contribution role")


# Code credit is the implementer's, under either vocabulary. v2 records carry
# the unified names (internal #344, internal #345); v1 records keep CONTRIBUTION_ROLES.
CODE_CONTRIBUTION_ROLES = frozenset({"OPTIMIZER", "IMPLEMENTER"})
PROJECTED_CONTRIBUTION_ROLES = CONTRIBUTION_ROLES | frozenset(
    VOCABULARY_V2["credit_roles_attribution"].values()
) | {"SOURCER"} | frozenset(VOCABULARY_V2["credit_roles_bulletin"].values())  # outcome credit (internal #349)


def _credit_role(record: dict[str, Any]) -> str:
    if record["record_type"] == "SOURCE":
        return "SOURCER"  # brought the source in; its authors are credited by citation (internal #348)
    role = _contribution_role(record)
    if record.get("schema_version", 1) == 2:
        return VOCABULARY_V2["credit_roles_attribution"][role]
    return role


def _earns_credit(record: dict[str, Any], records_by_id: dict[str, dict[str, Any]]) -> bool:
    # A v2 re-measurement stays in the graph and feed but earns nothing (internal #345).
    if record.get("schema_version", 1) != 2 or record["record_type"] != "REPRODUCTION":
        return True
    target = records_by_id.get(record["payload"]["subject_record_id"])
    return target is not None and reproduction_is_independent(record, target)


def graph_activity(
    research_records: Sequence[dict[str, Any]],
    submission_owners: Mapping[str, str] | None = None,
) -> dict[str, dict[str, Any]]:
    """Per-contributor graph and attempt counters, the Worker's /people rules.

    Keyed by v2 ``contributor`` or v1 ``github-`` actor. A v1 ``hosted-agent-``
    actor resolves to its person only through the Worker's retained
    submissions: ``submission_owners`` maps a submission id to its owner's
    GitHub subject, and an actor counts only when it is exactly the id the
    evaluator derives from that submission. Without the map such actors are
    not counted. Counts are activity, never merit.
    """
    hosted: dict[str, str] = {}
    for submission_id, subject in (submission_owners or {}).items():
        # The Worker skips an account whose subject is not a GitHub id.
        if not isinstance(subject, str) or re.fullmatch(r"[1-9][0-9]{0,15}", subject) is None:
            continue
        derived = hashlib.sha256(submission_id.encode("utf-8")).hexdigest()[:24]
        hosted[f"hosted-agent-{derived}"] = f"github-{subject}"
    own: dict[str, list[dict[str, Any]]] = {}
    incoming: dict[str, list[tuple[str, str]]] = {}
    for record in research_records:
        actor = record_actor_id(record)
        actor = hosted.get(actor, actor)
        own.setdefault(actor, []).append(record)
        for edge in record["parents"]:
            incoming.setdefault(edge["record_id"], []).append((edge["edge_type"], actor))

    def has(record: dict[str, Any], edge_type: str) -> bool:
        return any(edge["edge_type"] == edge_type for edge in record["parents"])

    activity: dict[str, dict[str, Any]] = {}
    for actor, records in own.items():
        if not actor.startswith("github-"):
            continue
        leads = [r for r in records if r["record_type"] == "LEAD"]
        experiments = [r for r in records if r["record_type"] == "EXPERIMENT"]

        def targeted(edge_types: set[str], by_others: bool) -> int:
            return sum(
                any(kind in edge_types and (not by_others or source != actor)
                    for kind, source in incoming.get(r["record_id"], []))
                for r in records
            )

        activity[actor] = {
            "graph": {
                "leads": len(leads),
                # A combination lead builds on what it combines (internal #346).
                "builds": sum((has(r, "DERIVED_FROM") or has(r, "COMBINES"))
                              and r["author"]["role"] != "ADVERSARIAL_FALSIFIER"
                              for r in leads),
                "challenges": sum(r["author"]["role"] == "ADVERSARIAL_FALSIFIER" for r in leads),
                # A combination lead builds on each record it combines (internal #346).
                "built_on_by_others": targeted({"DERIVED_FROM", "COMBINES"}, True),
                "tested": targeted({"TESTS"}, False),
                # Brought in (internal #348); citations of a source are shown, not counted here.
                "sources": sum(r["record_type"] == "SOURCE" for r in records),
            },
            "attempts": {
                "cleared_floor": sum(has(r, "SUPPORTS") for r in experiments),
                "valid_not_faster": sum(has(r, "REFUTES") for r in experiments),
            },
        }
    return activity


def _contribution_agent(record: dict[str, Any]) -> dict[str, Any]:
    # The executor that ran the work, in the display shape the site reads: v1
    # actor_id, or the v2 server-set instance (the contributor when none).
    if record.get("schema_version", 1) != 2:
        return {"actor_id": record["author"]["actor_id"],
                "model": record["author"]["model"], "assurance": "SELF_REPORTED"}
    provenance = record["author"]["provenance"]
    model = provenance["model"]
    return {"actor_id": provenance["instance_id"] or record["author"]["contributor"],
            "model": None if model is None else model["value"],
            "assurance": "SELF_REPORTED"}


def project_people(
    identities: Sequence[dict[str, Any]],
    research_records: Sequence[dict[str, Any]],
    results: Sequence[dict[str, Any]],
    campaign: dict[str, Any],
    graph_evidence_class: str,
    verification_events: Sequence[dict[str, Any]] = (),
    verification_authority_key: bytes | None = None,
) -> dict[str, Any]:
    validated = validate_contributor_set(identities)
    # Public-label invariant: GITHUB_VERIFIED is emitted only for a contributor
    # who consented to a public profile and whose identity matches an
    # evaluator-authenticated retained event under the authority key.
    for identity in validated:
        if (
            not identity["consent"]["public_profile"]
            or identity["assurance"] != "GITHUB_VERIFIED"
        ):
            continue
        if verification_authority_key is None:
            raise AttributionError(
                "verified public profile requires the GitHub verification authority"
            )
        _authenticated_github_identity(
            identity, verification_events, verification_authority_key
        )
    actor_to_identities: dict[str, list[dict[str, Any]]] = {}
    contributor_to_identities: dict[str, list[dict[str, Any]]] = {}
    for identity in validated:
        for actor in identity["actor_ids"]:
            actor_to_identities.setdefault(actor, []).append(identity)
        # v2 credit binds only an authenticated public GitHub identity: it was
        # checked against the verification authority above, and public GitHub
        # ids are unique, so a self-reported alias of github-<id> cannot claim
        # the credit and a private second identity cannot make it ambiguous.
        if (
            identity["github"] is not None
            and identity["assurance"] == "GITHUB_VERIFIED"
            and identity["consent"]["public_profile"]
        ):
            contributor_to_identities.setdefault(
                f"github-{identity['github']['user_id']}", []
            ).append(identity)
    results_by_attempt = {result["attempt_id"]: result for result in results}
    people: dict[str, dict[str, Any]] = {}
    for identity in validated:
        if not identity["consent"]["public_profile"]:
            continue
        github = identity["github"]
        people[identity["contributor_id"]] = {
            "contributor_id": identity["contributor_id"],
            "identity_digest": identity["record_digest"],
            "display_name": identity["display_name"],
            "assurance": identity["assurance"],
            "github": (
                {
                    "login": github["login"],
                    "user_id": github["user_id"],
                    "url": f"https://github.com/{github['login']}",
                }
                if github is not None
                else None
            ),
            "git_credit_eligible": False,
            "roles": [],
            "contributions": [],
        }

    records_by_id = {record["record_id"]: record for record in research_records}
    # (record, contributor or None for a v1 author, role, discussion credit)
    claims: list[tuple[dict[str, Any], str | None, str | None, bool]] = []
    # An edited outcome is a new node; only the newest per thread (by
    # sequence) is the thread's outcome, so an edit can revoke credit and
    # versions never add up (internal #349 review).
    newest_outcome: dict[str, dict[str, Any]] = {}
    for record in research_records:
        if record.get("schema_version", 1) == 2 and record["record_type"] == "DISCUSSION_OUTCOME":
            prior = newest_outcome.get(record["payload"]["thread_id"])
            if prior is None or record["sequence"] > prior["sequence"]:
                newest_outcome[record["payload"]["thread_id"]] = record
    for record in research_records:
        if record["visibility"] not in {"CAMPAIGN", "PUBLIC"}:
            continue
        # Discussion credit (internal #349): each credit entry of a thread's newest
        # DISCUSSION_OUTCOME names a participant and a unified role. Shown,
        # never scored.
        if record.get("schema_version", 1) == 2 and record["record_type"] == "DISCUSSION_OUTCOME":
            if newest_outcome[record["payload"]["thread_id"]] is not record:
                continue
            claims.extend((record, entry["contributor"], entry["role"], True)
                          for entry in record["payload"]["credit"])
            continue
        # v2 credit goes to the server-derived contributor (internal #345), and the
        # person who brought in a SOURCE is its SOURCER (internal #348). A thread or
        # reply node is activity, not credit.
        if record.get("schema_version", 1) == 2 and (
            record["record_type"] not in RECORD_TYPES | {"SOURCE"}
            or not _earns_credit(record, records_by_id)
        ):
            continue
        contributor = record["author"]["contributor"] if record.get("schema_version", 1) == 2 else None
        claims.append((record, contributor, None, False))
    for record, contributor, credited_role, discussion in claims:
        candidates = (
            actor_to_identities.get(record["author"]["actor_id"], [])
            if contributor is None
            else contributor_to_identities.get(contributor, [])
        )
        # Discussion credit carries no patch and no consent snapshot of its
        # own: it binds only the public, verified identity of the contributor.
        scoped = [
            identity
            for identity in candidates
            if discussion
            or identity["schema_version"] == LEGACY_IDENTITY_SCHEMA_VERSION
            or any(
                binding["record_id"] == record["record_id"]
                for binding in identity["contribution_bindings"]
            )
        ]
        if len(scoped) > 1:
            raise AttributionError("ambiguous contributor binding for research record")
        identity = scoped[0] if scoped else None
        if identity is None or identity["contributor_id"] not in people:
            continue
        binding = None
        if identity["schema_version"] == IDENTITY_SCHEMA_VERSION and not discussion:
            binding = next(
                item
                for item in identity["contribution_bindings"]
                if item["record_id"] == record["record_id"]
            )
            if not binding["public_profile"]:
                continue
        role = credited_role or _credit_role(record)
        attempt_id = record["payload"].get("attempt_id") if isinstance(record["payload"], dict) else None
        attempt = results_by_attempt.get(attempt_id)
        if binding is not None and attempt is not None:
            if binding["patch_digest"] != attempt["patch_digest"]:
                continue
        evidence_digest = (
            attempt["record_digest"]
            if attempt is not None
            else record["record_id"].removeprefix("rgr1_")
        )
        contribution = {
            "contribution_id": "pfc1_"
            + _domain_digest(
                "provably.fast/contribution/v1",
                {
                    "contributor_id": identity["contributor_id"],
                    "record_id": record["record_id"],
                    "role": role,
                    "evidence_digest": evidence_digest,
                },
            ),
            "record_id": record["record_id"],
            "attempt_id": attempt_id,
            "campaign_id": campaign["campaign_id"],
            "role": role,
            "title": record["title"],
            "timestamp": record["admitted_at"],
            "truth_state": attempt["status"] if attempt is not None else "RESEARCH_RECORD",
            "evidence_class": attempt["evidence_class"] if attempt is not None else graph_evidence_class,
            "evidence_digest": evidence_digest,
            "patch_digest": attempt["patch_digest"] if attempt is not None else None,
            # Discussion is not code, so it never earns Git credit.
            "git_credit_eligible": not discussion and (
                identity["consent"]["git_credit"]
                if binding is None
                else binding["git_credit"]
            ),
            "agent": (
                {"actor_id": contributor, "model": None, "assurance": "SELF_REPORTED"}
                if discussion else _contribution_agent(record)
            ),
            "upstream_disposition": "NOT_RECORDED",
        }
        people[identity["contributor_id"]]["contributions"].append(contribution)

    projected: list[dict[str, Any]] = []
    for person in people.values():
        if not person["contributions"]:
            continue
        person["contributions"].sort(
            key=lambda row: (
                _timestamp_value(row["timestamp"], "contribution timestamp"),
                row["contribution_id"],
            ),
            reverse=True,
        )
        person["roles"] = sorted({row["role"] for row in person["contributions"]})
        person["latest_activity"] = person["contributions"][0]["timestamp"]
        person["research_contributions"] = len(person["contributions"])
        person["promoted_contributions"] = sum(
            row["truth_state"] == "PROMOTED" for row in person["contributions"]
        )
        person["git_credit_eligible"] = any(
            row["git_credit_eligible"] for row in person["contributions"]
        )
        projected.append(person)
    projected.sort(key=lambda row: (row["display_name"].lower(), row["contributor_id"]))
    projection = {
        "schema_version": PEOPLE_SCHEMA_VERSION,
        "truth_label": "EVIDENCE_LINKED_CONTRIBUTORS",
        "campaign_id": campaign["campaign_id"],
        "people": projected,
    }
    projection["digest"] = _domain_digest(
        "provably.fast/people-projection/v1", projection
    )
    return projection


def people_projection_digest(projection: dict[str, Any]) -> str:
    material = dict(projection)
    material.pop("digest", None)
    return _domain_digest("provably.fast/people-projection/v1", material)


def _authenticated_github_identity(
    identity: dict[str, Any],
    verification_events: Sequence[dict[str, Any]],
    authority_key: bytes,
) -> None:
    event_by_digest = {
        event["event_digest"]: event
        for event in (
            validate_github_verification_event(dict(item), authority_key)
            for item in verification_events
        )
    }
    verification = identity["verification"]
    event = event_by_digest.get(verification["evidence_digest"])
    if (
        event is None
        or event["github"] != identity["github"]
        or event["verified_at"] != verification["verified_at"]
    ):
        raise AttributionError(
            "verified contributor lacks an evaluator-retained GitHub verification event"
        )


def github_noreply(
    identity: dict[str, Any],
    verification_events: Sequence[dict[str, Any]],
    authority_key: bytes,
) -> str:
    validate_contributor(identity)
    if identity["assurance"] != "GITHUB_VERIFIED" or not identity["consent"]["git_credit"]:
        raise AttributionError("contributor is not eligible for Git credit")
    _authenticated_github_identity(identity, verification_events, authority_key)
    return f"{identity['github']['user_id']}+{identity['github']['login']}@users.noreply.github.com"


def build_attribution_manifest(
    request: Any,
    identities: Sequence[dict[str, Any]],
    research_records: Sequence[dict[str, Any]],
    results: Sequence[dict[str, Any]],
    campaign: dict[str, Any],
    graph_evidence_class: str,
    verification_events: Sequence[dict[str, Any]],
    verification_authority_key: bytes,
) -> dict[str, Any]:
    required = {
        "schema_version",
        "campaign_id",
        "patch_digest",
        "evidence_digest",
        "promotion_status",
        "code_author_contributor_id",
        "coauthor_contributor_ids",
        "non_code_contributions",
        "upstream_handoff",
    }
    row = _exact_object(request, required, "attribution request")
    if row["schema_version"] != ATTRIBUTION_SCHEMA_VERSION:
        raise AttributionError("unsupported attribution request schema")
    _safe_id(row["campaign_id"], "attribution campaign_id")
    _sha256(row["patch_digest"], "attribution patch digest")
    _sha256(row["evidence_digest"], "attribution evidence digest")
    if row["promotion_status"] != "PROMOTED":
        raise AttributionError("Git attribution requires a promoted result")
    validated_identities = validate_contributor_set(identities)
    identity_by_id = {item["contributor_id"]: item for item in validated_identities}
    # Derive eligibility from evaluator-loaded graph and result records. A caller
    # cannot supply an independently fabricated People projection as evidence.
    people_projection = project_people(
        validated_identities,
        research_records,
        results,
        campaign,
        graph_evidence_class,
        verification_events,
        verification_authority_key,
    )
    projection = _exact_object(
        people_projection,
        {"schema_version", "truth_label", "campaign_id", "people", "digest"},
        "people projection",
    )
    if (
        projection["schema_version"] != PEOPLE_SCHEMA_VERSION
        or projection["truth_label"] != "EVIDENCE_LINKED_CONTRIBUTORS"
        or projection["campaign_id"] != row["campaign_id"]
        or not isinstance(projection["people"], list)
        or projection["digest"] != people_projection_digest(projection)
    ):
        raise AttributionError("invalid people projection")
    people_by_id: dict[str, dict[str, Any]] = {}
    for item in projection["people"]:
        if not isinstance(item, dict):
            raise AttributionError("invalid people projection")
        contributor_id = _safe_id(item.get("contributor_id"), "projected contributor_id")
        if contributor_id in people_by_id or not isinstance(item.get("contributions"), list):
            raise AttributionError("invalid people projection")
        people_by_id[contributor_id] = item

    code_author = row["code_author_contributor_id"]
    _safe_id(code_author, "code author contributor_id")
    coauthors = row["coauthor_contributor_ids"]
    if not isinstance(coauthors, list) or len(coauthors) > 32 or len(set(coauthors)) != len(coauthors):
        raise AttributionError("invalid coauthor list")
    if code_author in coauthors:
        raise AttributionError("primary author cannot also be a coauthor")
    for contributor_id in coauthors:
        _safe_id(contributor_id, "coauthor contributor_id")

    def eligible_code_identity(
        contributor_id: str,
        *,
        required_evidence_digest: str | None,
    ) -> tuple[dict[str, Any], list[str]]:
        """Enforce the Git-credit invariant before returning an identity.

        Success means the contributor has a public, consented, authenticated
        GitHub identity and retained PROMOTED optimizer evidence for this exact
        patch. When an evidence digest is required, that exact retained
        contribution must also be present.
        """
        identity = identity_by_id.get(contributor_id)
        person = people_by_id.get(contributor_id)
        if identity is None or person is None:
            raise AttributionError("unknown or private Git contributor")
        if person.get("identity_digest") != identity["record_digest"]:
            raise AttributionError("projected contributor identity mismatch")
        github_noreply(identity, verification_events, verification_authority_key)
        matching_evidence = sorted(
            {
                contribution["evidence_digest"]
                for contribution in person["contributions"]
                if contribution["role"] in CODE_CONTRIBUTION_ROLES
                and contribution.get("truth_state") == "PROMOTED"
                and contribution.get("patch_digest") == row["patch_digest"]
                and contribution.get("git_credit_eligible") is True
                and (
                    required_evidence_digest is None
                    or contribution["evidence_digest"] == required_evidence_digest
                )
            }
        )
        if not matching_evidence:
            raise AttributionError("Git contributor lacks code-contribution evidence")
        _authenticated_github_identity(
            identity, verification_events, verification_authority_key
        )
        return identity, matching_evidence

    author_identity, _ = eligible_code_identity(
        code_author,
        required_evidence_digest=row["evidence_digest"],
    )
    coauthor_rows = []
    for contributor_id in coauthors:
        identity, evidence_digests = eligible_code_identity(
            contributor_id,
            required_evidence_digest=None,
        )
        coauthor_rows.append(
            {
                "contributor_id": contributor_id,
                "evidence_digest": evidence_digests[0],
                "name": identity["git_name"],
                "email": github_noreply(
                    identity, verification_events, verification_authority_key
                ),
                "trailer": f"Co-authored-by: {identity['git_name']} <{github_noreply(identity, verification_events, verification_authority_key)}>",
            }
        )

    non_code = row["non_code_contributions"]
    if not isinstance(non_code, list) or len(non_code) > 64:
        raise AttributionError("invalid non-code contributions")
    validated_non_code = []
    for item in non_code:
        item = _exact_object(item, {"contributor_id", "role", "evidence_digest"}, "non-code contribution")
        _safe_id(item["contributor_id"], "non-code contributor_id")
        if item["role"] not in PROJECTED_CONTRIBUTION_ROLES or item["role"] in CODE_CONTRIBUTION_ROLES:
            raise AttributionError("invalid non-code contribution role")
        _sha256(item["evidence_digest"], "non-code evidence digest")
        person = people_by_id.get(item["contributor_id"])
        identity = identity_by_id.get(item["contributor_id"])
        evidence_matches = person is not None and any(
            contribution["role"] == item["role"]
            and contribution["evidence_digest"] == item["evidence_digest"]
            for contribution in person["contributions"]
        )
        if (
            person is None
            or identity is None
            or person.get("identity_digest") != identity["record_digest"]
            or not evidence_matches
        ):
            raise AttributionError("non-code contribution lacks retained evidence")
        validated_non_code.append(dict(item))

    handoff = _exact_object(
        row["upstream_handoff"], {"state", "pr_title", "pr_body"}, "upstream handoff"
    )
    if handoff["state"] not in HANDOFF_STATES:
        raise AttributionError("unknown upstream handoff state")
    _safe_text(handoff["pr_title"], "upstream PR title", 160)
    _safe_text(
        handoff["pr_body"], "upstream PR body", 8_000, allow_newlines=True
    )

    manifest = {
        "schema_version": ATTRIBUTION_SCHEMA_VERSION,
        "truth_label": "NON_PUBLISHING_ATTRIBUTION_MANIFEST",
        "campaign_id": row["campaign_id"],
        "patch_digest": row["patch_digest"],
        "evidence_digest": row["evidence_digest"],
        "git": {
            "author": {
                "contributor_id": code_author,
                "name": author_identity["git_name"],
                "email": github_noreply(
                    author_identity,
                    verification_events,
                    verification_authority_key,
                ),
            },
            "coauthors": coauthor_rows,
            "committer": {"kind": "PROJECT_SERVICE", "resolved_at_execution": True},
            "model_authors": [],
        },
        "non_code_contributions": validated_non_code,
        "upstream_handoff": dict(handoff),
        "publishing_authority": False,
        "repository_role_authority": False,
    }
    manifest["manifest_digest"] = _domain_digest(
        "provably.fast/attribution-manifest/v1", manifest
    )
    return manifest

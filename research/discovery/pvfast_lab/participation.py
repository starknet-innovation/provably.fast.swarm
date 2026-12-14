from __future__ import annotations

import datetime as dt
import fcntl
import hashlib
import json
import os
import re
import stat
from pathlib import Path
from typing import Any, BinaryIO, Callable, Sequence

from .research_graph import canonical_json_bytes, campaign_digest, reproduction_counts


# The public participation and claim contracts remain at v1. Submission v2
# adds staging-time evidence without invalidating existing claim ledgers.
PARTICIPATION_SCHEMA_VERSION = 1
CLAIM_SCHEMA_VERSION = 1
SUBMISSION_SCHEMA_VERSION = 2
SUPPORTED_SUBMISSION_SCHEMA_VERSIONS = (1, 2)
MAX_LEDGER_BYTES = 8 * 1024 * 1024
MAX_EVENT_BYTES = 128 * 1024
MAX_PATCH_BYTES = 4 * 1024 * 1024
MAX_RECORDS_RETURNED = 500
SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$")
MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 .:_/+~-]{0,127}$")
RECORD_ID_RE = re.compile(r"^rgr1_[0-9a-f]{64}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class ParticipationError(ValueError):
    pass


def participation_contract() -> dict[str, Any]:
    return {
        "schema_version": PARTICIPATION_SCHEMA_VERSION,
        "truth_label": "PUBLIC_ALPHA_MANUAL_ADMISSION",
        "claim_events": ["CLAIM", "RELEASE"],
        "submission_states": ["AWAITING_REVIEW"],
        "machine_output": "JSON_ON_STDOUT_DIAGNOSTICS_ON_STDERR",
        "credential_policy": "PARTICIPANT_LOCAL",
        "retry_policy": "CLIENT_IDEMPOTENCY_KEY",
        "execution_policy": "NO_UNREVIEWED_SOURCE_EXECUTION",
    }


def inspect_campaign(campaign: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema_version": PARTICIPATION_SCHEMA_VERSION,
        "campaign_id": campaign["campaign_id"],
        "campaign_digest": campaign_digest(campaign),
        "title": campaign["title"],
        "truth_label": campaign["truth_label"],
        "challenge": campaign["challenge"],
        "upstream": campaign["upstream"],
        "measurement": campaign["measurement"],
        "participation": participation_contract(),
    }


def project_graph_records(
    records: Sequence[dict[str, Any]],
    results: Sequence[dict[str, Any]],
    *,
    record_type: str | None = None,
    role: str | None = None,
    limit: int = 100,
) -> list[dict[str, Any]]:
    if limit < 1 or limit > MAX_RECORDS_RETURNED:
        raise ParticipationError(
            f"limit must be between 1 and {MAX_RECORDS_RETURNED}"
        )
    attempts = {result["attempt_id"]: result for result in results}
    projected: list[dict[str, Any]] = []
    for record in records:
        if record_type is not None and record["record_type"] != record_type:
            continue
        if role is not None and record["author"]["role"] != role:
            continue
        attempt = None
        if record["record_type"] in {"EXPERIMENT", "REPRODUCTION"}:
            attempt = attempts.get(record["payload"]["attempt_id"])
        projected.append(
            {
                "record_id": record["record_id"],
                "sequence": record["sequence"],
                "record_type": record["record_type"],
                "title": record["title"],
                "summary": record["summary"],
                "author": record["author"],
                "visibility": record["visibility"],
                "parents": record["parents"],
                "attempt": None
                if attempt is None
                else {
                    "attempt_id": attempt["attempt_id"],
                    "status": attempt["status"],
                    "reason_code": attempt["reason_code"],
                },
            }
        )
    return projected[-limit:]


def find_graph_record(
    records: Sequence[dict[str, Any]], record_id: str
) -> dict[str, Any]:
    if RECORD_ID_RE.fullmatch(record_id) is None:
        raise ParticipationError("invalid research record identity")
    matches = [record for record in records if record["record_id"] == record_id]
    if len(matches) != 1:
        raise ParticipationError("research record does not exist")
    return matches[0]


def next_graph_work(
    records: Sequence[dict[str, Any]], results: Sequence[dict[str, Any]]
) -> list[dict[str, Any]]:
    attempts = {result["attempt_id"]: result for result in results}
    tested = {
        edge["record_id"]
        for record in records
        if record["record_type"] == "EXPERIMENT"
        for edge in record["parents"]
        if edge["edge_type"] == "TESTS"
    }
    by_id = {record["record_id"]: record for record in records}
    # Only a reproduction that can stand as independent evidence retires the
    # suggestion; an author's own re-run does not (internal #363).
    reproduced = {
        record["payload"]["subject_record_id"]
        for record in records
        if record["record_type"] == "REPRODUCTION"
        and record["payload"]["subject_record_id"] in by_id
        and reproduction_counts(record, by_id[record["payload"]["subject_record_id"]])
    }
    suggestions: list[dict[str, Any]] = []
    for record in records:
        if record["record_type"] == "LEAD" and record["record_id"] not in tested:
            suggestions.append(
                {
                    "action": "TEST_LEAD",
                    "record_id": record["record_id"],
                    "title": record["title"],
                    "reason": "lead has no retained experiment",
                }
            )
        elif record["record_type"] == "EXPERIMENT":
            attempt = attempts.get(record["payload"]["attempt_id"])
            if (
                attempt is not None
                and attempt["status"] == "RESEARCH_CANDIDATE"
                and record["record_id"] not in reproduced
            ):
                suggestions.append(
                    {
                        "action": "REPRODUCE_EXPERIMENT",
                        "record_id": record["record_id"],
                        "title": record["title"],
                        "reason": "research candidate lacks independent reproduction",
                    }
                )
    if not suggestions:
        suggestions.append(
            {
                "action": "OPEN_EXPLORATION",
                "record_id": None,
                "title": "Explore a new mechanism",
                "reason": "no untested lead or unreproduced research candidate is available",
            }
        )
    return suggestions


def claim_graph_record(
    path: Path,
    *,
    campaign: dict[str, Any],
    records: Sequence[dict[str, Any]],
    record_id: str,
    actor_id: str,
    model: str,
    lease_minutes: int,
    allow_parallel: bool,
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    record = find_graph_record(records, record_id)
    if record["record_type"] == "FINALIST_HANDOFF":
        raise ParticipationError("terminal handoff records cannot be claimed")
    _safe_id(actor_id, "actor_id")
    _model(model)
    if lease_minutes < 5 or lease_minutes > 360:
        raise ParticipationError("lease_minutes must be between 5 and 360")
    timestamp = _utc_now(now)
    expected_digest = campaign_digest(campaign)
    expires = timestamp + dt.timedelta(minutes=lease_minutes)
    event = {
        "schema_version": CLAIM_SCHEMA_VERSION,
        "event_type": "CLAIM",
        "event_id": "",
        "campaign_id": campaign["campaign_id"],
        "campaign_digest": campaign_digest(campaign),
        "record_id": record_id,
        "actor_id": actor_id,
        "model": model,
        "created_at": _timestamp(timestamp),
        "expires_at": _timestamp(expires),
        "claim_id": "",
        "released_claim_id": None,
    }
    event["claim_id"] = _event_digest("provably.fast/claim/v1", event)
    event["event_id"] = _event_digest("provably.fast/claim-event/v1", event)

    def update(events: list[dict[str, Any]]) -> tuple[dict[str, Any] | None, dict[str, Any]]:
        _validate_claim_history(events)
        _validate_claim_campaign(events, campaign["campaign_id"], expected_digest)
        active = _active_claims(events, timestamp)
        conflicts = [claim for claim in active if claim["record_id"] == record_id]
        owned = [claim for claim in conflicts if claim["actor_id"] == actor_id]
        if owned:
            return None, {
                **owned[-1],
                "existing": True,
                "parallel_claims": len(conflicts),
            }
        if conflicts and not allow_parallel:
            raise ParticipationError(
                "record already has an active claim; pass --allow-parallel to make duplicate work explicit"
            )
        _validate_claim_history([*events, event])
        return event, {
            **event,
            "existing": False,
            "parallel_claims": len(conflicts),
        }

    return _transact_events(path, _validate_claim_event, update)


def release_graph_claim(
    path: Path,
    *,
    campaign: dict[str, Any],
    claim_id: str,
    actor_id: str,
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    _sha256(claim_id, "claim_id")
    _safe_id(actor_id, "actor_id")
    timestamp = _utc_now(now)
    expected_digest = campaign_digest(campaign)

    def update(events: list[dict[str, Any]]) -> tuple[dict[str, Any], dict[str, Any]]:
        _validate_claim_history(events)
        _validate_claim_campaign(events, campaign["campaign_id"], expected_digest)
        active = {
            claim["claim_id"]: claim for claim in _active_claims(events, timestamp)
        }
        claim = active.get(claim_id)
        if claim is None or claim["actor_id"] != actor_id:
            raise ParticipationError("active claim does not exist for this actor")
        event = {
            "schema_version": CLAIM_SCHEMA_VERSION,
            "event_type": "RELEASE",
            "event_id": "",
            "campaign_id": campaign["campaign_id"],
            "campaign_digest": expected_digest,
            "record_id": claim["record_id"],
            "actor_id": actor_id,
            "model": claim["model"],
            "created_at": _timestamp(timestamp),
            "expires_at": claim["expires_at"],
            "claim_id": "",
            "released_claim_id": claim_id,
        }
        event["claim_id"] = _event_digest("provably.fast/release/v1", event)
        event["event_id"] = _event_digest("provably.fast/claim-event/v1", event)
        _validate_claim_history([*events, event])
        return event, event

    return _transact_events(path, _validate_claim_event, update)


def list_active_claims(
    path: Path, campaign: dict[str, Any], *, now: dt.datetime | None = None
) -> list[dict[str, Any]]:
    timestamp = _utc_now(now)
    expected_id = campaign["campaign_id"]
    expected_digest = campaign_digest(campaign)
    events = _load_claim_events(path)
    for event in events:
        if (
            event["campaign_id"] != expected_id
            or event["campaign_digest"] != expected_digest
        ):
            raise ParticipationError("claim ledger belongs to another campaign")
    return _active_claims(events, timestamp)


def list_submissions(path: Path, campaign: dict[str, Any]) -> list[dict[str, Any]]:
    expected_id = campaign["campaign_id"]
    expected_digest = campaign_digest(campaign)
    events = _load_events(path, validate_retained_submission)
    for event in events:
        if (
            event["campaign_id"] != expected_id
            or event["campaign_digest"] != expected_digest
        ):
            raise ParticipationError("submission queue belongs to another campaign")
    return events


def find_submission(
    path: Path, campaign: dict[str, Any], submission_id: str
) -> dict[str, Any]:
    _sha256(submission_id, "submission_id")
    matches = [
        submission
        for submission in list_submissions(path, campaign)
        if submission["submission_id"] == submission_id
    ]
    if len(matches) != 1:
        raise ParticipationError("submission does not exist")
    return matches[0]


def stage_submission(
    *,
    queue_path: Path,
    object_root: Path,
    campaign: dict[str, Any],
    patch_path: Path,
    actor_id: str,
    model: str,
    title: str,
    summary: str,
    parent_record_ids: Sequence[str],
    idempotency_key: str,
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    event, patch = prepare_submission(
        campaign=campaign,
        patch_path=patch_path,
        actor_id=actor_id,
        model=model,
        title=title,
        summary=summary,
        parent_record_ids=parent_record_ids,
        idempotency_key=idempotency_key,
        now=now,
    )
    return _stage_prepared_submission(
        queue_path=queue_path,
        object_root=object_root,
        event=event,
        patch=patch,
        idempotency_key=idempotency_key,
    )


def stage_submission_bytes(
    *,
    queue_path: Path,
    object_root: Path,
    campaign: dict[str, Any],
    patch: bytes,
    actor_id: str,
    model: str,
    title: str,
    summary: str,
    parent_record_ids: Sequence[str],
    idempotency_key: str,
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    """Quarantine the exact supplied bytes without reopening a mutable path."""
    event, validated_patch = prepare_submission_bytes(
        campaign=campaign,
        patch=patch,
        actor_id=actor_id,
        model=model,
        title=title,
        summary=summary,
        parent_record_ids=parent_record_ids,
        idempotency_key=idempotency_key,
        now=now,
    )
    return _stage_prepared_submission(
        queue_path=queue_path,
        object_root=object_root,
        event=event,
        patch=validated_patch,
        idempotency_key=idempotency_key,
    )


def _stage_prepared_submission(
    *,
    queue_path: Path,
    object_root: Path,
    event: dict[str, Any],
    patch: bytes,
    idempotency_key: str,
) -> dict[str, Any]:
    patch_digest = event["patch_digest"]
    if event.get("schema_version") == SUBMISSION_SCHEMA_VERSION:
        if (
            event.get("submitted_at") is not None
            or event.get("retained_record_digest") is not None
        ):
            raise ParticipationError(
                "prepared submission already contains staging evidence"
            )
        # Record the actual submission moment; `created_at` keeps the event's
        # creation (preview) time and remains the identity material.
        submitted_at = _utc_now(None)
        if submitted_at < _parse_timestamp(event["created_at"]):
            raise ParticipationError("submission time precedes preview time")
        event = {
            **event,
            "submitted_at": _timestamp(submitted_at),
            "retained_record_digest": "",
        }
        event["retained_record_digest"] = _retained_submission_digest(event)

    def retain_after_idempotency_check(
        existing: list[dict[str, Any]],
    ) -> tuple[Callable[[], None], Callable[[], None]]:
        created, commit, rollback = _prepare_object(object_root, patch_digest, patch)
        if created and any(
            item.get("patch_digest") == patch_digest for item in existing
        ):
            # The object repairs an existing queue reference, so a later ledger
            # failure must preserve it rather than roll it back.
            return commit, commit
        return commit, rollback

    retained = _append_event(
        queue_path,
        event,
        validate_retained_submission,
        idempotency_key=idempotency_key,
        prepare=retain_after_idempotency_check,
    )
    # An idempotent retry does not run prepare. Verify that its referenced
    # content-addressed object still exists and repair it from the supplied bytes.
    _retain_object(object_root, retained["patch_digest"], patch)
    return retained


def prepare_submission(
    *,
    campaign: dict[str, Any],
    patch_path: Path,
    actor_id: str,
    model: str,
    title: str,
    summary: str,
    parent_record_ids: Sequence[str],
    idempotency_key: str,
    now: dt.datetime | None = None,
) -> tuple[dict[str, Any], bytes]:
    """Build the exact quarantined event without mutating the intake queue."""
    patch = _read_regular_file(patch_path, MAX_PATCH_BYTES, "patch")
    return prepare_submission_bytes(
        campaign=campaign,
        patch=patch,
        actor_id=actor_id,
        model=model,
        title=title,
        summary=summary,
        parent_record_ids=parent_record_ids,
        idempotency_key=idempotency_key,
        now=now,
    )


def prepare_submission_bytes(
    *,
    campaign: dict[str, Any],
    patch: bytes,
    actor_id: str,
    model: str,
    title: str,
    summary: str,
    parent_record_ids: Sequence[str],
    idempotency_key: str,
    now: dt.datetime | None = None,
) -> tuple[dict[str, Any], bytes]:
    """Build a quarantined event from an immutable caller-owned snapshot."""
    _safe_id(actor_id, "actor_id")
    _model(model)
    _bounded_text(title, "title", 160)
    _bounded_text(summary, "summary", 1200)
    _safe_id(idempotency_key, "idempotency_key")
    if len(parent_record_ids) > 32 or len(set(parent_record_ids)) != len(parent_record_ids):
        raise ParticipationError("parent records must be unique and contain at most 32 entries")
    for record_id in parent_record_ids:
        if RECORD_ID_RE.fullmatch(record_id) is None:
            raise ParticipationError("invalid parent research record identity")
    if not isinstance(patch, bytes) or len(patch) > MAX_PATCH_BYTES:
        raise ParticipationError(
            f"patch must be bytes of at most {MAX_PATCH_BYTES} bytes"
        )
    patch_digest = hashlib.sha256(patch).hexdigest()
    timestamp = _utc_now(now)
    event = {
        "schema_version": SUBMISSION_SCHEMA_VERSION,
        "submission_id": "",
        "state": "AWAITING_REVIEW",
        "campaign_id": campaign["campaign_id"],
        "campaign_digest": campaign_digest(campaign),
        "base_commit": campaign["upstream"]["commit"],
        "base_tree": campaign["upstream"]["tree"],
        "patch_digest": patch_digest,
        "patch_bytes": len(patch),
        "actor_id": actor_id,
        "model": model,
        "title": title,
        "summary": summary,
        "parent_record_ids": list(parent_record_ids),
        "idempotency_key": idempotency_key,
        "created_at": _timestamp(timestamp),
        "execution_authorized": False,
    }
    event["submitted_at"] = None
    event["retained_record_digest"] = None
    event["submission_id"] = _submission_identity_digest(event)
    _validate_submission(event)
    return event, patch


def validate_retained_submission(event: dict[str, Any]) -> None:
    """Ledger-side submission check: staged events must record submission time."""
    _validate_submission(event)
    if event["schema_version"] == SUBMISSION_SCHEMA_VERSION and (
        not isinstance(event["submitted_at"], str)
        or not isinstance(event["retained_record_digest"], str)
    ):
        raise ParticipationError(
            "retained submissions must bind their actual submission time"
        )


def _active_claims(
    events: Sequence[dict[str, Any]], now: dt.datetime
) -> list[dict[str, Any]]:
    released = {
        event["released_claim_id"]
        for event in events
        if event["event_type"] == "RELEASE"
    }
    return [
        event
        for event in events
        if event["event_type"] == "CLAIM"
        and event["claim_id"] not in released
        and _parse_timestamp(event["expires_at"]) > now
    ]


def _validate_claim_event(event: dict[str, Any]) -> None:
    keys = {
        "schema_version",
        "event_type",
        "event_id",
        "campaign_id",
        "campaign_digest",
        "record_id",
        "actor_id",
        "model",
        "created_at",
        "expires_at",
        "claim_id",
        "released_claim_id",
    }
    _exact_keys(event, keys, "claim event")
    if event["schema_version"] != CLAIM_SCHEMA_VERSION:
        raise ParticipationError("unsupported claim schema")
    if event["event_type"] not in {"CLAIM", "RELEASE"}:
        raise ParticipationError("unsupported claim event type")
    _safe_id(event["campaign_id"], "campaign_id")
    _sha256(event["campaign_digest"], "campaign_digest")
    if RECORD_ID_RE.fullmatch(event["record_id"]) is None:
        raise ParticipationError("invalid claim record_id")
    _safe_id(event["actor_id"], "actor_id")
    _model(event["model"])
    _sha256(event["event_id"], "event_id")
    _sha256(event["claim_id"], "claim_id")
    created = _parse_timestamp(event["created_at"])
    expires = _parse_timestamp(event["expires_at"])
    if expires <= created:
        raise ParticipationError("claim expiry must follow creation")
    if event["event_type"] == "CLAIM":
        if event["released_claim_id"] is not None:
            raise ParticipationError("claim event cannot release another claim")
        expected_claim = _event_digest("provably.fast/claim/v1", event)
    else:
        _sha256(event["released_claim_id"], "released_claim_id")
        expected_claim = _event_digest("provably.fast/release/v1", event)
    if event["claim_id"] != expected_claim:
        raise ParticipationError("claim identity mismatch")
    if event["event_id"] != _event_digest("provably.fast/claim-event/v1", event):
        raise ParticipationError("claim event identity mismatch")


def _load_claim_events(path: Path) -> list[dict[str, Any]]:
    events = _load_events(path, _validate_claim_event)
    _validate_claim_history(events)
    return events


def _validate_claim_history(events: Sequence[dict[str, Any]]) -> None:
    claims: dict[str, dict[str, Any]] = {}
    released: set[str] = set()
    previous_created: dt.datetime | None = None
    for event in events:
        created = _parse_timestamp(event["created_at"])
        if previous_created is not None and created < previous_created:
            raise ParticipationError("claim ledger timestamps are out of order")
        previous_created = created
        if event["event_type"] == "CLAIM":
            if event["claim_id"] in claims:
                raise ParticipationError("duplicate claim identity")
            claims[event["claim_id"]] = event
            continue

        released_claim_id = event["released_claim_id"]
        claim = claims.get(released_claim_id)
        if claim is None:
            raise ParticipationError("release refers to an unknown claim")
        if released_claim_id in released:
            raise ParticipationError("claim was released more than once")
        matching_fields = (
            "campaign_id",
            "campaign_digest",
            "record_id",
            "actor_id",
            "model",
            "expires_at",
        )
        if any(event[field] != claim[field] for field in matching_fields):
            raise ParticipationError("release does not match its claim")
        if created >= _parse_timestamp(claim["expires_at"]):
            raise ParticipationError("expired claim cannot be released")
        released.add(released_claim_id)


def _validate_claim_campaign(
    events: Sequence[dict[str, Any]], campaign_id: str, expected_digest: str
) -> None:
    if any(
        event["campaign_id"] != campaign_id
        or event["campaign_digest"] != expected_digest
        for event in events
    ):
        raise ParticipationError("claim ledger belongs to another campaign")


def _validate_submission(event: dict[str, Any]) -> None:
    keys = {
        "schema_version",
        "submission_id",
        "state",
        "campaign_id",
        "campaign_digest",
        "base_commit",
        "base_tree",
        "patch_digest",
        "patch_bytes",
        "actor_id",
        "model",
        "title",
        "summary",
        "parent_record_ids",
        "idempotency_key",
        "created_at",
        "execution_authorized",
    }
    if event.get("schema_version") == SUBMISSION_SCHEMA_VERSION:
        keys = keys | {"submitted_at", "retained_record_digest"}
    _exact_keys(event, keys, "submission")
    if event["schema_version"] not in SUPPORTED_SUBMISSION_SCHEMA_VERSIONS:
        raise ParticipationError("unsupported submission schema")
    if event["schema_version"] == SUBMISSION_SCHEMA_VERSION:
        submitted_at = event["submitted_at"]
        retained_digest = event["retained_record_digest"]
        if (submitted_at is None) != (retained_digest is None):
            raise ParticipationError("incomplete submission staging evidence")
        if submitted_at is not None:
            submitted = _parse_timestamp(submitted_at)
            _sha256(retained_digest, "retained_record_digest")
            if submitted < _parse_timestamp(event["created_at"]):
                raise ParticipationError("submission time precedes preview time")
            if retained_digest != _retained_submission_digest(event):
                raise ParticipationError("retained submission digest mismatch")
    if event["state"] != "AWAITING_REVIEW" or event["execution_authorized"] is not False:
        raise ParticipationError("alpha submissions must remain quarantined")
    _safe_id(event["campaign_id"], "campaign_id")
    for field in ("submission_id", "campaign_digest", "patch_digest"):
        _sha256(event[field], field)
    for field in ("base_commit", "base_tree"):
        value = event[field]
        if not isinstance(value, str) or re.fullmatch(r"[0-9a-f]{40}", value) is None:
            raise ParticipationError(f"invalid {field}")
    if not isinstance(event["patch_bytes"], int) or not 0 < event["patch_bytes"] <= MAX_PATCH_BYTES:
        raise ParticipationError("invalid patch size")
    _safe_id(event["actor_id"], "actor_id")
    _model(event["model"])
    _bounded_text(event["title"], "title", 160)
    _bounded_text(event["summary"], "summary", 1200)
    _safe_id(event["idempotency_key"], "idempotency_key")
    parents = event["parent_record_ids"]
    if not isinstance(parents, list) or len(parents) > 32 or len(set(parents)) != len(parents):
        raise ParticipationError("invalid parent research records")
    if any(not isinstance(item, str) or RECORD_ID_RE.fullmatch(item) is None for item in parents):
        raise ParticipationError("invalid parent research record identity")
    _parse_timestamp(event["created_at"])
    if event["submission_id"] != _submission_identity_digest(event):
        raise ParticipationError("submission identity mismatch")


def _load_events(path: Path, validator: Any) -> list[dict[str, Any]]:
    try:
        raw = _read_regular_file(path, MAX_LEDGER_BYTES, "ledger")
    except FileNotFoundError:
        return []
    return _parse_events(raw, validator)


def _parse_events(raw: bytes, validator: Any) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    identities: set[str] = set()
    for number, line in enumerate(raw.splitlines(keepends=True), 1):
        if not line.endswith(b"\n"):
            raise ParticipationError(f"ledger record {number} is unterminated")
        if len(line) > MAX_EVENT_BYTES:
            raise ParticipationError("ledger event exceeds its byte limit")
        try:
            event = json.loads(line)
        except (UnicodeDecodeError, ValueError) as exc:
            raise ParticipationError(f"invalid ledger record {number}") from exc
        if not isinstance(event, dict) or canonical_json_bytes(event) != line:
            raise ParticipationError(f"noncanonical ledger record {number}")
        validator(event)
        identity = event.get("event_id", event.get("submission_id"))
        if not isinstance(identity, str) or identity in identities:
            raise ParticipationError("duplicate or missing ledger event identity")
        identities.add(identity)
        events.append(event)
    return events


def _append_event(
    path: Path,
    event: dict[str, Any],
    validator: Any,
    *,
    idempotency_key: str | None = None,
    prepare: Callable[
        [list[dict[str, Any]]],
        tuple[Callable[[], None], Callable[[], None]],
    ] | None = None,
) -> dict[str, Any]:
    validator(event)

    def update(existing: list[dict[str, Any]]) -> tuple[dict[str, Any] | None, dict[str, Any]]:
        if idempotency_key is not None:
            matching = [
                item
                for item in existing
                if item.get("actor_id") == event.get("actor_id")
                and item.get("idempotency_key") == idempotency_key
            ]
            if len(matching) > 1:
                raise ParticipationError("duplicate submission idempotency key")
            if matching:
                retained = matching[0]
                # `submitted_at` records the staging moment and is excluded,
                # like `created_at`, from retry identity: an exact retry must
                # return the original event with its original submission time.
                comparison_fields = set(event) - {
                    "submission_id",
                    "created_at",
                    "submitted_at",
                    "retained_record_digest",
                }
                if any(retained[field] != event[field] for field in comparison_fields):
                    raise ParticipationError(
                        "idempotency key already belongs to a different submission"
                    )
                return None, retained
        identity = event.get("event_id", event.get("submission_id"))
        if any(
            item.get("event_id", item.get("submission_id")) == identity
            for item in existing
        ):
            raise ParticipationError("duplicate ledger event identity")
        return event, event

    return _transact_events(path, validator, update, prepare=prepare)


def _transact_events(
    path: Path,
    validator: Any,
    update: Callable[
        [list[dict[str, Any]]],
        tuple[dict[str, Any] | None, dict[str, Any]],
    ],
    *,
    prepare: Callable[
        [list[dict[str, Any]]],
        tuple[Callable[[], None], Callable[[], None]],
    ] | None = None,
) -> dict[str, Any]:
    """Validate and atomically append while holding one stable directory.

    Existing records and the proposed event are validated under the ledger lock.
    All reads, temporary writes, replacement, and durability syncs are relative
    to one no-follow directory descriptor. A failed pre-publication write rolls
    back newly prepared quarantine content; rollback failure is surfaced rather
    than silently orphaning that content.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    parent_fd = _open_directory(path.parent, "ledger parent")
    try:
        lock_fd = _open_lock_at(parent_fd, f".{path.name}.lock")
        with os.fdopen(lock_fd, "r+b", closefd=True) as lock:
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
            current = b""
            try:
                current = _read_regular_at(
                    parent_fd, path.name, MAX_LEDGER_BYTES, "ledger"
                )
            except FileNotFoundError:
                pass
            existing = _parse_events(current, validator)
            event, result = update(existing)
            if event is None:
                return result
            validator(event)
            encoded = canonical_json_bytes(event)
            if len(encoded) > MAX_EVENT_BYTES:
                raise ParticipationError("ledger event exceeds its byte limit")
            if len(current) + len(encoded) > MAX_LEDGER_BYTES:
                raise ParticipationError("ledger exceeds its byte limit")
            prepared = prepare(existing) if prepare is not None else None
            temporary = f".{path.name}.{os.getpid()}.{os.urandom(8).hex()}.tmp"
            temp_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
            if hasattr(os, "O_NOFOLLOW"):
                temp_flags |= os.O_NOFOLLOW
            temp_fd: int | None = None
            replaced = False
            try:
                temp_fd = os.open(temporary, temp_flags, 0o600, dir_fd=parent_fd)
                with os.fdopen(temp_fd, "wb", closefd=True) as handle:
                    temp_fd = None  # fdopen owns and closes the descriptor.
                    handle.write(current)
                    handle.write(encoded)
                    handle.flush()
                    os.fsync(handle.fileno())
                os.replace(
                    temporary,
                    path.name,
                    src_dir_fd=parent_fd,
                    dst_dir_fd=parent_fd,
                )
                replaced = True
                os.fsync(parent_fd)
                _ensure_directory_identity(
                    path.parent, parent_fd, "ledger parent"
                )
            except BaseException as publication_error:
                if prepared is not None:
                    finalize = prepared[0] if replaced else prepared[1]
                    try:
                        finalize()
                    except Exception as cleanup_error:
                        raise ParticipationError(
                            "ledger publication failed and quarantine cleanup "
                            f"also failed: {cleanup_error}"
                        ) from publication_error
                raise
            else:
                if prepared is not None:
                    prepared[0]()
            finally:
                if temp_fd is not None:
                    try:
                        os.close(temp_fd)
                    except OSError:
                        pass
                try:
                    os.unlink(temporary, dir_fd=parent_fd)
                except FileNotFoundError:
                    pass
        return result
    finally:
        os.close(parent_fd)


def _retain_object(root: Path, digest: str, content: bytes) -> bool:
    created, commit, _ = _prepare_object(root, digest, content)
    commit()
    return created


def _prepare_object(
    root: Path, digest: str, content: bytes
) -> tuple[bool, Callable[[], None], Callable[[], None]]:
    """Retain bytes under an exclusive root lock until commit or rollback."""
    _sha256(digest, "object digest")
    root.mkdir(parents=True, exist_ok=True)
    root_fd = _open_directory(root, "object root")
    lock_fd: int | None = None
    lock: BinaryIO | None = None
    try:
        lock_fd = _open_lock_at(root_fd, ".objects.lock")
        lock = os.fdopen(lock_fd, "r+b", closefd=True)
        lock_fd = None  # fdopen owns and closes the descriptor.
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
    except BaseException:
        if lock is not None:
            lock.close()
        elif lock_fd is not None:
            os.close(lock_fd)
        os.close(root_fd)
        raise
    created = False
    released = False

    def release() -> None:
        nonlocal released
        if released:
            return
        released = True
        assert lock is not None
        lock.close()
        os.close(root_fd)

    def remove_owned() -> None:
        if not created:
            return
        try:
            retained = _read_regular_at(
                root_fd, digest, MAX_PATCH_BYTES, "retained object"
            )
            if retained != content:
                raise ParticipationError(
                    "retained object changed before rollback"
                )
            os.unlink(digest, dir_fd=root_fd)
            os.fsync(root_fd)
        except FileNotFoundError:
            return

    try:
        try:
            retained = _read_regular_at(
                root_fd, digest, MAX_PATCH_BYTES, "retained object"
            )
        except FileNotFoundError:
            retained = None
        if retained is not None:
            if retained != content:
                raise ParticipationError("retained object digest collision")
            return False, release, release

        temporary = f".{digest}.{os.getpid()}.{os.urandom(8).hex()}.tmp"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        descriptor: int | None = None
        try:
            descriptor = os.open(temporary, flags, 0o600, dir_fd=root_fd)
            with os.fdopen(descriptor, "wb", closefd=True) as handle:
                descriptor = None
                handle.write(content)
                handle.flush()
                os.fsync(handle.fileno())
            try:
                os.link(
                    temporary,
                    digest,
                    src_dir_fd=root_fd,
                    dst_dir_fd=root_fd,
                    follow_symlinks=False,
                )
                created = True
            except FileExistsError:
                retained = _read_regular_at(
                    root_fd, digest, MAX_PATCH_BYTES, "retained object"
                )
                if retained != content:
                    raise ParticipationError("retained object digest collision")
            os.fsync(root_fd)
            _ensure_directory_identity(root, root_fd, "object root")
        finally:
            if descriptor is not None:
                try:
                    os.close(descriptor)
                except OSError:
                    pass
            try:
                os.unlink(temporary, dir_fd=root_fd)
            except FileNotFoundError:
                pass
    except BaseException as retention_error:
        try:
            remove_owned()
        except Exception as cleanup_error:
            raise ParticipationError(
                "object retention failed and cleanup also failed: "
                f"{cleanup_error}"
            ) from retention_error
        finally:
            release()
        raise

    def commit() -> None:
        release()

    def rollback() -> None:
        try:
            remove_owned()
        finally:
            release()

    return created, commit, rollback


def _open_directory(path: Path, context: str) -> int:
    flags = os.O_RDONLY | os.O_DIRECTORY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise ParticipationError(f"cannot open {context}: {exc}") from exc
    if not stat.S_ISDIR(os.fstat(descriptor).st_mode):
        os.close(descriptor)
        raise ParticipationError(f"{context} must be a directory")
    return descriptor


def _open_lock_at(directory_fd: int, name: str) -> int:
    flags = os.O_RDWR
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        return os.open(
            name, flags | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=directory_fd
        )
    except FileExistsError:
        return os.open(name, flags, dir_fd=directory_fd)


def _ensure_directory_identity(path: Path, descriptor: int, context: str) -> None:
    try:
        current = os.stat(path, follow_symlinks=False)
        opened = os.fstat(descriptor)
    except OSError as exc:
        raise ParticipationError(f"cannot revalidate {context}: {exc}") from exc
    if (
        not stat.S_ISDIR(current.st_mode)
        or current.st_dev != opened.st_dev
        or current.st_ino != opened.st_ino
    ):
        raise ParticipationError(f"{context} changed during publication")


def _read_regular_at(
    directory_fd: int, name: str, maximum: int, context: str
) -> bytes:
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(name, flags, dir_fd=directory_fd)
    except FileNotFoundError:
        raise
    except OSError as exc:
        raise ParticipationError(f"cannot open {context}: {exc}") from exc
    try:
        with os.fdopen(descriptor, "rb", closefd=True) as handle:
            metadata = os.fstat(handle.fileno())
            if not stat.S_ISREG(metadata.st_mode):
                raise ParticipationError(f"{context} must be a regular file")
            if metadata.st_size > maximum:
                raise ParticipationError(f"{context} exceeds its byte limit")
            payload = handle.read(maximum + 1)
    except OSError as exc:
        raise ParticipationError(f"cannot read {context}: {exc}") from exc
    if len(payload) > maximum:
        raise ParticipationError(f"{context} exceeds its byte limit")
    return payload


def _read_regular_file(path: Path, maximum: int, context: str) -> bytes:
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags)
    except FileNotFoundError:
        raise
    except OSError as exc:
        raise ParticipationError(f"cannot open {context}: {exc}") from exc
    try:
        with os.fdopen(descriptor, "rb", closefd=True) as handle:
            metadata = os.fstat(handle.fileno())
            if not stat.S_ISREG(metadata.st_mode):
                raise ParticipationError(f"{context} must be a regular file")
            if metadata.st_size > maximum:
                raise ParticipationError(f"{context} exceeds its byte limit")
            payload = handle.read(maximum + 1)
    except OSError as exc:
        raise ParticipationError(f"cannot read {context}: {exc}") from exc
    if len(payload) > maximum:
        raise ParticipationError(f"{context} exceeds its byte limit")
    return payload


def _exact_keys(value: Any, keys: set[str], context: str) -> None:
    if not isinstance(value, dict) or set(value) != keys:
        raise ParticipationError(f"{context} keys mismatch")


def _safe_id(value: Any, context: str) -> str:
    if not isinstance(value, str) or SAFE_ID_RE.fullmatch(value) is None:
        raise ParticipationError(f"invalid {context}")
    return value


def _model(value: Any) -> str:
    if not isinstance(value, str) or MODEL_RE.fullmatch(value) is None:
        raise ParticipationError("invalid self-reported model")
    return value


def _sha256(value: Any, context: str) -> str:
    if not isinstance(value, str) or SHA256_RE.fullmatch(value) is None:
        raise ParticipationError(f"invalid {context}")
    return value


def _bounded_text(value: Any, context: str, maximum: int) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > maximum:
        raise ParticipationError(f"{context} must contain at most {maximum} characters")
    if any(ord(character) < 32 and character not in "\n\t" for character in value):
        raise ParticipationError(f"{context} contains control characters")
    return value


def _utc_now(value: dt.datetime | None) -> dt.datetime:
    if value is None:
        return dt.datetime.now(dt.timezone.utc)
    if value.tzinfo != dt.timezone.utc:
        raise ParticipationError("time must use UTC")
    return value


def _timestamp(value: dt.datetime) -> str:
    return value.isoformat().replace("+00:00", "Z")


def _parse_timestamp(value: Any) -> dt.datetime:
    if not isinstance(value, str) or not value.endswith("Z"):
        raise ParticipationError("invalid UTC timestamp")
    try:
        parsed = dt.datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise ParticipationError("invalid UTC timestamp") from exc
    if parsed.tzinfo != dt.timezone.utc:
        raise ParticipationError("invalid UTC timestamp")
    return parsed


def _event_digest(domain: str, value: dict[str, Any]) -> str:
    material = dict(value)
    if "event_id" in material:
        material["event_id"] = ""
    if "claim_id" in material:
        material["claim_id"] = ""
    if "submission_id" in material:
        material["submission_id"] = ""
    digest = hashlib.sha256()
    digest.update(domain.encode("ascii"))
    digest.update(b"\0")
    digest.update(canonical_json_bytes(material))
    return digest.hexdigest()


def _submission_identity_digest(event: dict[str, Any]) -> str:
    material = {
        key: value
        for key, value in event.items()
        if key not in {"submitted_at", "retained_record_digest"}
    }
    return _event_digest("provably.fast/submission/v1", material)


def _retained_submission_digest(event: dict[str, Any]) -> str:
    material = {**event, "retained_record_digest": ""}
    digest = hashlib.sha256()
    digest.update(b"provably.fast/submission-retained/v1\0")
    digest.update(canonical_json_bytes(material))
    return digest.hexdigest()

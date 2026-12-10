from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
from typing import Any

from .attribution import (
    AttributionError,
    canonical_json_bytes,
    make_contributor_record,
    make_github_verification_event,
)


SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
GITHUB_LOGIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,37}[a-z0-9])?$")


def _exact(value: Any, keys: set[str], context: str) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != keys:
        raise AttributionError(f"{context} keys mismatch")
    return value


def _positive_millis(value: Any, context: str) -> int:
    if (
        not isinstance(value, int)
        or isinstance(value, bool)
        or not 1 <= value <= 8_640_000_000_000_000
    ):
        raise AttributionError(f"invalid {context}")
    return value


def _rfc3339(millis: int) -> str:
    value = dt.datetime.fromtimestamp(millis / 1000, tz=dt.timezone.utc)
    return value.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _wire_json(value: Any) -> bytes:
    # Must match the Worker's sorted compact JSON, unescaped Unicode and UTF-8
    # bytes exactly; this is the cross-runtime authenticated-bundle preimage.
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def authenticated_contribution_digest(material: dict[str, Any]) -> str:
    digest = hashlib.sha256()
    digest.update(b"provably.fast/authenticated-contribution/v1\0")
    digest.update(_wire_json(material))
    return digest.hexdigest()


def import_authenticated_contribution(
    bundle: Any, authority_key: bytes
) -> dict[str, Any]:
    """Convert a trusted hosted export into evaluator-authenticated credit.

    The hosted service establishes account ownership and captures consent. The
    evaluator revalidates those retained links and is the only component that
    can mint the HMAC-authenticated verification event used by attribution.
    """
    row = _exact(
        bundle,
        {
            "schema_version",
            "truth_label",
            "submission",
            "github_observation",
            "consent",
            "contribution",
            "content_digest",
        },
        "authenticated contribution bundle",
    )
    if row["schema_version"] != 1 or row["truth_label"] != "AUTHENTICATED_CONTRIBUTION_OWNERSHIP":
        raise AttributionError("unsupported authenticated contribution bundle")
    material = {key: value for key, value in row.items() if key != "content_digest"}
    if (
        not isinstance(row["content_digest"], str)
        or SHA256_RE.fullmatch(row["content_digest"]) is None
        or row["content_digest"] != authenticated_contribution_digest(material)
    ):
        raise AttributionError("authenticated contribution bundle digest mismatch")

    submission = _exact(
        row["submission"],
        {
            "submission_id",
            "campaign_digest",
            "patch_digest",
            "record_id",
            "subject",
            "agent",
            "model",
            "submitted_at",
            "published_at",
        },
        "authenticated submission",
    )
    observation = _exact(
        row["github_observation"],
        {"id", "binding_sequence", "subject", "login", "observed_at"},
        "GitHub observation",
    )
    consent = _exact(
        row["consent"],
        {"public_profile", "git_credit", "captured_at", "event"},
        "submission consent",
    )
    contribution = _exact(
        row["contribution"], {"actor_id", "record_id"}, "contribution ownership"
    )

    for key in ("submission_id", "record_id"):
        if not isinstance(submission[key], str) or SAFE_ID_RE.fullmatch(submission[key]) is None:
            raise AttributionError(f"invalid submission {key}")
    for key in ("campaign_digest", "patch_digest"):
        if not isinstance(submission[key], str) or SHA256_RE.fullmatch(submission[key]) is None:
            raise AttributionError(f"invalid submission {key}")
    subject = submission["subject"]
    if not isinstance(subject, str) or re.fullmatch(r"[1-9][0-9]{0,15}", subject) is None:
        raise AttributionError("invalid authenticated GitHub subject")
    if observation["subject"] != subject or contribution["actor_id"] != f"github-{subject}":
        raise AttributionError("authenticated contribution subject mismatch")
    if contribution["record_id"] != submission["record_id"]:
        raise AttributionError("authenticated contribution record mismatch")
    login = observation["login"]
    if not isinstance(login, str) or GITHUB_LOGIN_RE.fullmatch(login) is None:
        raise AttributionError("invalid authenticated GitHub login")
    if not isinstance(observation["id"], str) or SAFE_ID_RE.fullmatch(observation["id"]) is None:
        raise AttributionError("invalid GitHub observation id")
    if (
        not isinstance(observation["binding_sequence"], int)
        or isinstance(observation["binding_sequence"], bool)
        or observation["binding_sequence"] <= 0
    ):
        raise AttributionError("invalid GitHub observation sequence")
    observed_at = _positive_millis(observation["observed_at"], "GitHub observation time")
    submitted_at = _positive_millis(submission["submitted_at"], "submission time")
    published_at = _positive_millis(submission["published_at"], "publication time")
    captured_at = _positive_millis(consent["captured_at"], "consent capture time")
    if not observed_at <= captured_at == submitted_at <= published_at:
        raise AttributionError("authenticated contribution time order mismatch")
    if not isinstance(consent["public_profile"], bool) or not isinstance(consent["git_credit"], bool):
        raise AttributionError("submission consent must be boolean")
    event = consent["event"]
    if event is None:
        if consent["public_profile"] or consent["git_credit"]:
            raise AttributionError("positive consent requires a retained consent event")
    else:
        event = _exact(
            event,
            {"id", "sequence", "subject", "public_profile", "git_credit", "recorded_at"},
            "retained consent event",
        )
        if (
            not isinstance(event["id"], str)
            or SAFE_ID_RE.fullmatch(event["id"]) is None
            or not isinstance(event["sequence"], int)
            or isinstance(event["sequence"], bool)
            or event["sequence"] <= 0
            or event["subject"] != subject
            or event["public_profile"] != consent["public_profile"]
            or event["git_credit"] != consent["git_credit"]
            or _positive_millis(event["recorded_at"], "consent event time") > captured_at
        ):
            raise AttributionError("retained consent event mismatch")

    github = {"login": login, "user_id": int(subject)}
    verified_at = _rfc3339(observed_at)
    verification_event = make_github_verification_event(
        github, verified_at, authority_key
    )
    contributor = make_contributor_record(
        contributor_id=f"github-{subject}",
        actor_ids=[contribution["actor_id"]],
        display_name=login,
        assurance="GITHUB_VERIFIED",
        github=github,
        public_profile=consent["public_profile"],
        git_credit=consent["git_credit"],
        git_name=login if consent["git_credit"] else None,
        verification={
            "method": "GITHUB_OAUTH",
            "verified_at": verified_at,
            "evidence_digest": verification_event["event_digest"],
        },
        admitted_at=_rfc3339(published_at),
        contribution_bindings=[{
            "record_id": contribution["record_id"],
            "patch_digest": submission["patch_digest"],
            "public_profile": consent["public_profile"],
            "git_credit": consent["git_credit"],
        }],
    )
    receipt = {
        "schema_version": 1,
        "truth_label": "EVALUATOR_AUTHENTICATED_IDENTITY_IMPORT",
        "source_bundle_digest": row["content_digest"],
        "submission_id": submission["submission_id"],
        "record_id": submission["record_id"],
        "campaign_digest": submission["campaign_digest"],
        "patch_digest": submission["patch_digest"],
        "contributor_record_digest": contributor["record_digest"],
        "verification_event_digest": verification_event["event_digest"],
        "publishing_authority": False,
        "promotion_authority": False,
    }
    receipt["receipt_digest"] = hashlib.sha256(
        b"provably.fast/contribution-identity-import/v1\0"
        + canonical_json_bytes(receipt)
    ).hexdigest()
    return {
        "contributor": contributor,
        "verification_event": verification_event,
        "receipt": receipt,
    }

"""Host transport for the inactive internal whole-proof queue.

The scorer owns execution and evidence. This module only validates the Worker
lease and transfers bounded, digest-bound records over the existing evaluator
API. It cannot activate a campaign or score a candidate by itself.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import math
import re
from dataclasses import dataclass
from typing import Any

from .evaluator_dispatcher import EvaluatorAPI
from .internal_source_policy import (
    MAX_SURFACE_FILES, InternalSourcePolicy, in_new_file_surface, load_internal_policy,
)


_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
_ID = re.compile(r"[A-Za-z0-9_-]{1,128}\Z")
_ARRAY_INDEX = re.compile(r"(?:0|[1-9][0-9]*)\Z")
_MAX_SAFE_INTEGER = 2**53 - 1
_PHASES = frozenset({"ADMISSION", "BUILD", "PROOF", "VERIFY", "MEASURE"})
_TERMINAL = frozenset({
    "MEASURED_IMPROVEMENT", "VALID_NOT_FASTER", "INCONCLUSIVE",
    "REJECTED", "INFRASTRUCTURE_FAILED",
})
_MEASURED = frozenset({"MEASURED_IMPROVEMENT", "VALID_NOT_FASTER"})


class InternalTransportError(RuntimeError):
    pass


def _digest(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _hex64(value: Any) -> bool:
    return isinstance(value, str) and _HEX64.fullmatch(value) is not None


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"non-JSON constant: {value}")


def _safe_json_integer(value: str) -> int:
    number = int(value)
    if abs(number) > _MAX_SAFE_INTEGER:
        raise ValueError("JSON integer exceeds JavaScript's exact range")
    return number


def _evidence_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result or (_ARRAY_INDEX.fullmatch(key) and int(key) < 2**32 - 1):
            raise ValueError("duplicate or index-like JSON object key")
        result[key] = value
    return result


def source_map_digest(policy: InternalSourcePolicy) -> str:
    entries = sorted(policy.base_blobs.items())
    return _digest(json.dumps(entries, separators=(",", ":"), ensure_ascii=True).encode("ascii"))


def validate_terminal_result(state: str, result: dict[str, Any] | None,
                             evidence_digest: str | None) -> None:
    if state in _MEASURED:
        if not isinstance(result, dict) or set(result) != {
                "primary_ratio", "lower95", "upper95", "evidence_digest",
                "peak_memory_bytes", "frontier_peak_memory_bytes"}:
            raise InternalTransportError("internal measured result has an invalid shape")
        if any(type(result[name]) is not int or not 0 < result[name] <= _MAX_SAFE_INTEGER
               for name in ("peak_memory_bytes", "frontier_peak_memory_bytes")):
            raise InternalTransportError("internal measured result has an invalid peak memory")
        numbers = (result["lower95"], result["primary_ratio"], result["upper95"])
        if (any(type(value) not in (float, int)
                or (type(value) is int and abs(value) > _MAX_SAFE_INTEGER)
                or (type(value) is float and not math.isfinite(value)) or value <= 0
                for value in numbers)
                or not numbers[0] <= numbers[1] <= numbers[2]
                or (state == "MEASURED_IMPROVEMENT" and numbers[2] >= 1)):
            raise InternalTransportError("internal measured result has invalid bounds")
    elif state == "INCONCLUSIVE":
        memory_keys = {"peak_memory_bytes", "frontier_peak_memory_bytes"}
        if not isinstance(result, dict) or set(result) not in (
                {"evidence_digest"}, {"evidence_digest"} | memory_keys):
            raise InternalTransportError("internal inconclusive result has an invalid shape")
        if any(type(result[name]) is not int or not 0 < result[name] <= _MAX_SAFE_INTEGER
               for name in memory_keys & set(result)):
            raise InternalTransportError("internal inconclusive result has an invalid peak memory")
    elif result is not None:
        raise InternalTransportError("internal unmeasured state cannot carry a result")
    if state in _MEASURED | {"INCONCLUSIVE"}:
        if not _hex64(evidence_digest) or result["evidence_digest"] != evidence_digest:
            raise InternalTransportError("internal result does not bind retained evidence")


@dataclass(frozen=True)
class InternalContract:
    campaign_id: str
    campaign_digest: str
    scorer_digest: str
    policy: InternalSourcePolicy

    def __post_init__(self) -> None:
        if (not isinstance(self.campaign_id, str)
                or not _ID.fullmatch(self.campaign_id)
                or not _hex64(self.campaign_digest)
                or not _hex64(self.scorer_digest)):
            raise InternalTransportError("internal contract identity is malformed")

    @classmethod
    def from_frozen_policy(cls, campaign_id: str, campaign_digest: str,
                           scorer_digest: str) -> "InternalContract":
        return cls(campaign_id, campaign_digest, scorer_digest, load_internal_policy())

    def readiness_body(self) -> dict[str, str]:
        return {
            "campaign_id": self.campaign_id,
            "campaign_digest": self.campaign_digest,
            "policy_digest": self.policy.sha256,
            "source_map_digest": source_map_digest(self.policy),
            "scorer_digest": self.scorer_digest,
        }


@dataclass(frozen=True)
class InternalJob:
    job_id: str
    attempt_number: int
    fence: int
    lease_token: str
    lease_expires_at: int
    patch: bytes
    patch_sha256: str
    changed_paths: tuple[str, ...]
    agent_instance_id: str


class InternalProofTransport:
    def __init__(self, api: EvaluatorAPI, contract: InternalContract):
        self.api = api
        self.contract = contract

    @property
    def request_timeout_seconds(self) -> int:
        return self.api.timeout_seconds

    def register_readiness(self) -> int:
        body = self.contract.readiness_body()
        response = self.api.request("POST", "/api/evaluator/internal/readiness", body)
        if (response.get("schema_version") != 1 or response.get("state") != "READY"
                or not isinstance(response.get("expires_at"), int)
                or response["expires_at"] <= 0
                or any(response.get(key) != body[key] for key in (
                    "campaign_digest", "policy_digest", "source_map_digest",
                    "scorer_digest"))):
            raise InternalTransportError("internal readiness response disagrees with the frozen contract")
        return response["expires_at"]

    def claim(self) -> InternalJob | None:
        """Return only a lease bound to the frozen campaign, source map, scorer and patch."""
        response = self.api.request("POST", "/api/evaluator/internal/claim", {})
        if response.get("schema_version") != 1 or "job" not in response:
            raise InternalTransportError("internal claim response has an invalid shape")
        row = response["job"]
        if row is None:
            return None
        if not isinstance(row, dict) or set(row) != {
            "job_id", "campaign_digest", "policy_digest", "source_map_digest",
            "scorer_digest", "patch_digest", "patch_base64", "changed_paths",
            "agent_instance_id", "attempt_number", "fence", "lease_token",
            "lease_expires_at",
        }:
            raise InternalTransportError("internal claimed job has an invalid shape")
        expected = self.contract.readiness_body()
        if any(row.get(key) != expected[key] for key in (
                "campaign_digest", "policy_digest", "source_map_digest", "scorer_digest")):
            raise InternalTransportError("internal claimed job uses another contract")
        if (not isinstance(row["job_id"], str) or not _ID.fullmatch(row["job_id"])
                or not isinstance(row["agent_instance_id"], str)
                or not _ID.fullmatch(row["agent_instance_id"])
                or not isinstance(row["lease_token"], str)
                or not _ID.fullmatch(row["lease_token"])
                or type(row["attempt_number"]) is not int or row["attempt_number"] < 1
                or type(row["fence"]) is not int or row["fence"] < 1
                or type(row["lease_expires_at"]) is not int or row["lease_expires_at"] <= 0
                or not _hex64(row["patch_digest"])):
            raise InternalTransportError("internal claimed job identity is malformed")
        encoded = row["patch_base64"]
        if not isinstance(encoded, str) or len(encoded) > ((self.contract.policy.max_patch_bytes + 2) // 3) * 4:
            raise InternalTransportError("internal claimed patch is oversized")
        try:
            patch = base64.b64decode(encoded, validate=True)
        except (ValueError, binascii.Error) as exc:
            raise InternalTransportError("internal claimed patch is not canonical base64") from exc
        if (not patch or len(patch) > self.contract.policy.max_patch_bytes
                or base64.b64encode(patch).decode("ascii") != encoded
                or _digest(patch) != row["patch_digest"]):
            raise InternalTransportError("internal claimed patch digest or encoding disagrees")
        paths = row["changed_paths"]
        # A path is a pinned file the patch edits or a new .rs file under a directory root, as
        # intake and the patch parser accept; anything else is outside the frozen policy.
        if (not isinstance(paths, list) or not paths or len(paths) > MAX_SURFACE_FILES
                or any(not isinstance(path, str) or (path not in self.contract.policy.base_blobs
                                                     and not in_new_file_surface(path))
                       for path in paths)
                or paths != sorted(set(paths))):
            raise InternalTransportError("internal claimed paths are outside the frozen policy")
        return InternalJob(
            row["job_id"], row["attempt_number"], row["fence"], row["lease_token"],
            row["lease_expires_at"], patch, row["patch_digest"], tuple(paths),
            row["agent_instance_id"],
        )

    def heartbeat(self, job: InternalJob, phase: str) -> int:
        if phase not in _PHASES:
            raise InternalTransportError("internal job phase is invalid")
        response = self.api.request("POST", f"/api/evaluator/internal/jobs/{job.job_id}/heartbeat", {
            "fence": job.fence, "lease_token": job.lease_token, "phase": phase,
        })
        if (response.get("schema_version") != 1 or response.get("job_id") != job.job_id
                or response.get("phase") != phase
                or type(response.get("lease_expires_at")) is not int):
            raise InternalTransportError("internal heartbeat response is invalid")
        return response["lease_expires_at"]

    def store_evidence(self, job: InternalJob, evidence_json: str) -> str:
        if not isinstance(evidence_json, str):
            raise InternalTransportError("internal evidence is not JSON text")
        try:
            raw = evidence_json.encode("utf-8")
        except UnicodeError as exc:
            raise InternalTransportError("internal evidence is not UTF-8") from exc
        if not raw or len(raw) > 262_144:
            raise InternalTransportError("internal evidence is empty or oversized")
        try:
            value = json.loads(evidence_json, parse_constant=_reject_json_constant,
                               parse_float=_reject_json_constant,
                               parse_int=_safe_json_integer,
                               object_pairs_hook=_evidence_object)
        except (UnicodeError, ValueError, RecursionError) as exc:
            raise InternalTransportError("internal evidence is not JSON") from exc
        if not isinstance(value, dict) or json.dumps(value, separators=(",", ":"), ensure_ascii=False) != evidence_json:
            raise InternalTransportError("internal evidence must be a canonical JSON object")
        evidence_digest = _digest(raw)
        response = self.api.request("POST", f"/api/evaluator/internal/jobs/{job.job_id}/evidence", {
            "fence": job.fence, "lease_token": job.lease_token,
            "evidence_json": evidence_json, "evidence_sha256": evidence_digest,
        })
        if (response.get("schema_version") != 1 or response.get("job_id") != job.job_id
                or response.get("evidence_digest") != evidence_digest):
            raise InternalTransportError("internal evidence receipt is invalid")
        return evidence_digest

    def complete(self, job: InternalJob, *, state: str, reason_code: str,
                 result: dict[str, Any] | None = None) -> dict[str, Any]:
        if state not in _TERMINAL or not re.fullmatch(r"[A-Z0-9_]{3,64}", reason_code):
            raise InternalTransportError("internal terminal state or reason is invalid")
        validate_terminal_result(state, result,
                                 result.get("evidence_digest") if isinstance(result, dict) else None)
        response = self.api.request("POST", f"/api/evaluator/internal/jobs/{job.job_id}/result", {
            "fence": job.fence, "lease_token": job.lease_token,
            "state": state, "reason_code": reason_code, "result": result,
        })
        if (response.get("schema_version") != 1 or response.get("job_id") != job.job_id
                or response.get("state") != state
                or response.get("reason_code") != reason_code):
            raise InternalTransportError("internal completion response is invalid")
        return response

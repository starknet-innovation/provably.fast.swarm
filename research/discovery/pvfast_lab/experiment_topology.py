"""Matched-budget topology scheduler for internal issue #107.

The scheduler decides who sees which admitted evidence and in what order.  A
trusted dispatcher performs model execution and returns retained evidence
references; a separate resolver supplies the canonical admitted projection.
The scheduler never accepts agent-authored record contents as graph evidence.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import math
import os
import re
import secrets
import stat
from pathlib import Path
from typing import Any, Callable

from .experiment_manifest import (
    ARM_GRAPH_COORDINATION,
    ARM_INDEPENDENT_GROUP,
    ARM_SEQUENTIAL_CONTROL,
    manifest_digest,
    validate_experiment_manifest,
)
from .research_context import canonical_json_bytes

LOGGER = logging.getLogger(__name__)

TOPOLOGY_REQUEST_SCHEMA = "provably.fast/experiment-slot-request/v1"
TOPOLOGY_OUTCOME_SCHEMA = "provably.fast/experiment-slot-outcome/v1"
TOPOLOGY_RUN_SCHEMA = "provably.fast/experiment-topology-run/v1"
TOPOLOGY_TRUTH_LABEL = "EXECUTION_SCHEDULE_NOT_A_RESEARCH_RESULT"
TOPOLOGY_AUTHENTICATION_KEY_BYTES = 32
MAX_CONTEXT_RECORDS = 10_000
MAX_CONTEXT_BYTES = 8 * 1024 * 1024
MAX_TOPOLOGY_SLOTS = 4_096
MAX_TOPOLOGY_REPORT_BYTES = 512 * 1024 * 1024
MAX_TOPOLOGY_REPORT_NODES = 2_000_000
REPORT_ENVELOPE_RESERVE_BYTES = 1024 * 1024
SLOT_FIXED_RESERVE_BYTES = 64 * 1024
MAX_RECORD_REFERENCE_BYTES = len(canonical_json_bytes({
    "record_id": "x" * 128,
    "record_digest": "f" * 64,
}))
MAX_DISPATCH_OUTCOME_BYTES = (
    MAX_CONTEXT_BYTES + MAX_CONTEXT_RECORDS * MAX_RECORD_REFERENCE_BYTES + 64 * 1024
)
SHA256_RE = re.compile(r"[0-9a-f]{64}")
SAFE_REASON_RE = re.compile(r"[A-Z][A-Z0-9_]{0,79}")
EVALUATOR_REASON_CODES = frozenset({
    "DISPATCH_FAILED",
    "EVIDENCE_RESOLUTION_FAILED",
    "OUTCOME_VALIDATION_FAILED",
})
REQUEST_KEYS = {
    "schema", "request_digest", "experiment_id", "manifest_digest", "block_id",
    "arm_id", "arm_kind", "execution_position", "iteration", "slot_id", "role",
    "actor_id", "model", "adapter", "budget", "initial_graph_snapshot_digest",
    "visible_admitted_evidence", "visible_context_digest",
}


class ExperimentTopologyError(ValueError):
    def __init__(self, reason_code: str, detail: str) -> None:
        super().__init__(detail)
        self.reason_code = reason_code


class _ExecutedTopologyReport(dict[str, Any]):
    """Authenticated report plus evaluator-only resolution data for retention."""

    def __init__(
        self,
        report: dict[str, Any],
        *,
        initial_graph_snapshot: bytes,
        initial_references: list[dict[str, str]],
        resolution_snapshot: dict[
            tuple[str, str, str | None], dict[str, Any]
        ],
    ) -> None:
        super().__init__(report)
        self._initial_graph_snapshot = bytes(initial_graph_snapshot)
        self._initial_references = _detached(
            initial_references, "captured initial references"
        )
        self._resolution_snapshot = {
            key: _detached(value, "captured admitted evidence")
            for key, value in resolution_snapshot.items()
        }

    def retention_resolvers(self) -> tuple[
        Callable[[bytes], list[dict[str, str]]],
        Callable[[dict[str, str], str | None], dict[str, Any]],
    ]:
        def resolve_initial(snapshot: bytes) -> list[dict[str, str]]:
            _require(
                bytes(snapshot) == self._initial_graph_snapshot,
                "INITIAL_GRAPH_CHANGED",
                "captured initial graph snapshot differs from execution",
            )
            return _detached(
                self._initial_references, "captured initial references"
            )

        def resolve_admitted(
            reference: dict[str, str], producer_request_digest: str | None
        ) -> dict[str, Any]:
            validated = _record_reference(reference)
            key = (
                validated["record_id"],
                validated["record_digest"],
                producer_request_digest,
            )
            try:
                projection = self._resolution_snapshot[key]
            except KeyError as exc:
                raise ExperimentTopologyError(
                    "TOPOLOGY_EVIDENCE_UNAVAILABLE",
                    "captured admitted evidence is unavailable",
                ) from exc
            return _detached(projection, "captured admitted evidence")

        return resolve_initial, resolve_admitted


def _require(condition: Any, reason_code: str, detail: str) -> None:
    if not condition:
        raise ExperimentTopologyError(reason_code, detail)


def _exact_keys(value: Any, keys: set[str], context: str) -> dict[str, Any]:
    _require(isinstance(value, dict), "TOPOLOGY_EVIDENCE_INVALID", f"{context} must be an object")
    _require(
        set(value) == keys,
        "TOPOLOGY_EVIDENCE_INVALID",
        f"{context} must use the closed schema",
    )
    return value


def _sha256(value: Any, context: str) -> str:
    _require(
        isinstance(value, str) and SHA256_RE.fullmatch(value) is not None,
        "TOPOLOGY_EVIDENCE_INVALID",
        f"{context} must be lowercase sha256",
    )
    return value


def _record_reference(value: Any) -> dict[str, str]:
    reference = _exact_keys(value, {"record_id", "record_digest"}, "admitted evidence reference")
    _require(
        isinstance(reference["record_id"], str)
        and 1 <= len(reference["record_id"]) <= 128,
        "TOPOLOGY_EVIDENCE_INVALID",
        "admitted record id must be bounded",
    )
    _sha256(reference["record_digest"], "admitted record digest")
    return reference


def _visible_projection(value: Any, expected: dict[str, str]) -> dict[str, Any]:
    projection = _exact_keys(
        value,
        {"record_id", "record_digest", "record_type", "title", "summary", "payload"},
        "admitted evidence projection",
    )
    _require(
        projection["record_id"] == expected["record_id"]
        and projection["record_digest"] == expected["record_digest"],
        "TOPOLOGY_EVIDENCE_MISMATCH",
        "resolved evidence differs from the retained reference",
    )
    for key, maximum in (("record_type", 64), ("title", 160), ("summary", 1200)):
        _require(
            isinstance(projection[key], str) and 1 <= len(projection[key]) <= maximum,
            "TOPOLOGY_EVIDENCE_INVALID",
            f"admitted projection {key} must be bounded",
        )
    _require(isinstance(projection["payload"], dict), "TOPOLOGY_EVIDENCE_INVALID", "admitted projection payload must be an object")
    try:
        encoded = canonical_json_bytes(projection)
    except (TypeError, ValueError, RecursionError) as exc:
        raise ExperimentTopologyError(
            "TOPOLOGY_EVIDENCE_INVALID", "admitted projection is not canonical JSON data"
        ) from exc
    _require(len(encoded) <= MAX_CONTEXT_BYTES, "TOPOLOGY_EVIDENCE_INVALID", "admitted projection exceeds its byte limit")
    return projection


def _usage(value: Any, budget: dict[str, int]) -> tuple[dict[str, Any], dict[str, int]]:
    usage = _exact_keys(
        value,
        {"model_tokens", "evaluation_attempts", "cpu_build_seconds", "wall_seconds", "cost_usd"},
        "slot usage",
    )
    for key in ("evaluation_attempts", "cpu_build_seconds", "wall_seconds"):
        _require(
            type(usage[key]) is int and 0 <= usage[key] <= budget[key],
            "EXPERIMENT_BUDGET_EXCEEDED",
            f"slot usage exceeds {key} budget",
        )
    tokens = usage["model_tokens"]
    _require(
        tokens is None or (type(tokens) is int and 0 <= tokens <= budget["model_tokens"]),
        "EXPERIMENT_BUDGET_EXCEEDED",
        "slot model-token usage is invalid or over budget",
    )
    cost = usage["cost_usd"]
    _require(
        cost is None
        or (type(cost) in (int, float) and math.isfinite(cost) and cost >= 0),
        "TOPOLOGY_EVIDENCE_INVALID",
        "slot model cost must be a finite nonnegative number or null",
    )
    charged = {
        "model_tokens": budget["model_tokens"] if tokens is None else tokens,
        "evaluation_attempts": usage["evaluation_attempts"],
        "cpu_build_seconds": usage["cpu_build_seconds"],
        "wall_seconds": usage["wall_seconds"],
    }
    return usage, charged


def _validate_outcome(
    value: Any, *, request_digest: str, budget: dict[str, int]
) -> tuple[dict[str, Any], dict[str, int]]:
    outcome = _exact_keys(
        value,
        {"schema", "request_digest", "state", "reason_code", "admitted_evidence", "usage"},
        "slot outcome",
    )
    _require(
        outcome["schema"] == TOPOLOGY_OUTCOME_SCHEMA
        and outcome["request_digest"] == request_digest,
        "TOPOLOGY_EVIDENCE_MISMATCH",
        "slot outcome is not bound to its request",
    )
    _require(
        isinstance(outcome["state"], str)
        and outcome["state"] in {"COMPLETED", "FAILED", "INFRASTRUCTURE_FAILED"},
        "TOPOLOGY_EVIDENCE_INVALID",
        "slot outcome state is unsupported",
    )
    _require(
        isinstance(outcome["reason_code"], str)
        and SAFE_REASON_RE.fullmatch(outcome["reason_code"]) is not None,
        "TOPOLOGY_EVIDENCE_INVALID",
        "slot outcome requires a typed reason code",
    )
    references = outcome["admitted_evidence"]
    _require(
        isinstance(references, list) and len(references) <= MAX_CONTEXT_RECORDS,
        "TOPOLOGY_EVIDENCE_INVALID",
        "slot admitted evidence must be a bounded list",
    )
    validated = [_record_reference(reference) for reference in references]
    identities = [(item["record_id"], item["record_digest"]) for item in validated]
    _require(len(identities) == len(set(identities)), "TOPOLOGY_EVIDENCE_INVALID", "slot outcome repeats admitted evidence")
    _require(
        outcome["state"] == "COMPLETED" or not validated,
        "TOPOLOGY_EVIDENCE_INVALID",
        "failed slot cannot publish admitted evidence",
    )
    _, charged = _usage(outcome["usage"], budget)
    return outcome, charged


# Invariant: dispatcher-controlled outcomes cannot claim evaluator-reserved
# failure classifications; only evaluator code constructs those retained rows.
def _validate_dispatch_outcome(
    value: Any, *, request_digest: str, budget: dict[str, int]
) -> tuple[dict[str, Any], dict[str, int]]:
    outcome, charged = _validate_outcome(
        value, request_digest=request_digest, budget=budget
    )
    _require(
        outcome["reason_code"] not in EVALUATOR_REASON_CODES,
        "TOPOLOGY_EVIDENCE_INVALID",
        "dispatcher outcome uses an evaluator-reserved reason code",
    )
    return outcome, charged


def _request_digest(request: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_json_bytes({**request, "request_digest": ""})).hexdigest()


def _infrastructure_outcome(
    request_digest: str,
    budget: dict[str, int],
    reason_code: str,
    *,
    usage: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "schema": TOPOLOGY_OUTCOME_SCHEMA,
        "request_digest": request_digest,
        "state": "INFRASTRUCTURE_FAILED",
        "reason_code": reason_code,
        "admitted_evidence": [],
        "usage": usage or {
            "model_tokens": None,
            "evaluation_attempts": budget["evaluation_attempts"],
            "cpu_build_seconds": budget["cpu_build_seconds"],
            "wall_seconds": budget["wall_seconds"],
            "cost_usd": None,
        },
    }


def _notify_infrastructure_error(
    callback: Callable[[Exception, dict[str, Any]], None] | None,
    error: Exception,
    request: dict[str, Any],
) -> None:
    LOGGER.exception(
        "topology infrastructure failure for request %s",
        request.get("request_digest", "unknown"),
    )
    if callback is None:
        return
    try:
        callback(error, _detached(request, "infrastructure failure request"))
    except Exception:
        # Diagnostics must never erase the retained generic failure outcome.
        LOGGER.exception(
            "topology infrastructure diagnostic sink failed for request %s",
            request.get("request_digest", "unknown"),
        )


def _canonical_chunks(value: Any):
    encoder = json.JSONEncoder(
        sort_keys=True, separators=(",", ":"), ensure_ascii=True
    )
    for chunk in encoder.iterencode(value):
        yield chunk.encode("ascii")
    yield b"\n"


# Invariant: signing and verification share one evaluator-owned, nonzero,
# exactly 32-byte key and reject every other value before report processing.
def _report_authentication_key(value: bytes) -> bytes:
    _require(
        isinstance(value, bytes)
        and len(value) == TOPOLOGY_AUTHENTICATION_KEY_BYTES
        and value != b"\0" * TOPOLOGY_AUTHENTICATION_KEY_BYTES,
        "TOPOLOGY_AUTHENTICATION_INVALID",
        "topology report authentication key must be 32 nonzero bytes",
    )
    return value


def _report_digest(report: dict[str, Any]) -> str:
    digest = hashlib.sha256()
    for chunk in _canonical_chunks(
        {**report, "report_digest": "", "report_mac": ""}
    ):
        digest.update(chunk)
    return digest.hexdigest()


def _report_mac(report: dict[str, Any], authentication_key: bytes) -> str:
    signer = hmac.new(
        _report_authentication_key(authentication_key),
        b"provably.fast/experiment-topology-report/v1\0",
        hashlib.sha256,
    )
    for chunk in _canonical_chunks({**report, "report_mac": ""}):
        signer.update(chunk)
    return signer.hexdigest()


def _bounded_canonical_size(value: Any, remaining: int) -> int:
    size = 0
    for chunk in _canonical_chunks(value):
        size += len(chunk)
        _require(
            size <= remaining,
            "TOPOLOGY_REPORT_EXCEEDED",
            "topology report exceeds its aggregate byte bound",
        )
    return size


def _escaped_string_size(value: str, remaining: int) -> int:
    _require(
        len(value) + 2 <= remaining,
        "TOPOLOGY_REPORT_EXCEEDED",
        "topology report exceeds its aggregate byte bound",
    )
    size = 2
    for character in value:
        codepoint = ord(character)
        if character in {'"', "\\"}:
            size += 2
        elif codepoint < 0x20:
            size += 6
        elif codepoint <= 0x7F:
            size += 1
        elif codepoint <= 0xFFFF:
            size += 6
        else:
            size += 12
        _require(
            size <= remaining,
            "TOPOLOGY_REPORT_EXCEEDED",
            "topology report exceeds its aggregate byte bound",
        )
    return size


# Invariant: malformed nested values are rejected by bounded structural work
# before JSON encoding can allocate an unbounded escaped scalar or recurse.
def _require_structural_report_bound(
    value: Any, max_bytes: int | None = None
) -> None:
    if max_bytes is None:
        max_bytes = MAX_TOPOLOGY_REPORT_BYTES
    active_containers: set[int] = set()
    retained_bytes = 0
    nodes = 0

    def visit(item: Any, depth: int) -> None:
        nonlocal retained_bytes, nodes
        nodes += 1
        _require(
            nodes <= MAX_TOPOLOGY_REPORT_NODES,
            "TOPOLOGY_REPORT_EXCEEDED",
            "topology report exceeds its structural node bound",
        )
        _require(
            depth <= 100,
            "TOPOLOGY_REPORT_INVALID",
            "topology report exceeds its nesting bound",
        )
        remaining = max_bytes - retained_bytes
        if isinstance(item, str):
            retained_bytes += _escaped_string_size(item, remaining)
        elif item is None or type(item) is bool:
            retained_bytes += 5
        elif type(item) is int:
            digits = max(1, int(item.bit_length() * 0.30103) + 1)
            retained_bytes += digits + (1 if item < 0 else 0)
        elif type(item) is float:
            _require(
                math.isfinite(item),
                "TOPOLOGY_REPORT_INVALID",
                "topology report contains a non-finite number",
            )
            retained_bytes += 32
        elif isinstance(item, list):
            identity = id(item)
            _require(
                identity not in active_containers,
                "TOPOLOGY_REPORT_INVALID",
                "topology report contains cyclic containers",
            )
            active_containers.add(identity)
            retained_bytes += 2 + len(item)
            for nested in item:
                visit(nested, depth + 1)
            active_containers.remove(identity)
        elif isinstance(item, dict):
            identity = id(item)
            _require(
                identity not in active_containers,
                "TOPOLOGY_REPORT_INVALID",
                "topology report contains cyclic containers",
            )
            active_containers.add(identity)
            retained_bytes += 2 + 2 * len(item)
            for key, nested in item.items():
                _require(
                    isinstance(key, str),
                    "TOPOLOGY_REPORT_INVALID",
                    "topology report object keys must be strings",
                )
                retained_bytes += _escaped_string_size(
                    key, max_bytes - retained_bytes
                )
                visit(nested, depth + 1)
            active_containers.remove(identity)
        else:
            raise ExperimentTopologyError(
                "TOPOLOGY_REPORT_INVALID",
                "topology report contains unsupported values",
            )
        _require(
            retained_bytes <= max_bytes,
            "TOPOLOGY_REPORT_EXCEEDED",
            "topology report exceeds its aggregate byte bound",
        )

    visit(value, 0)


# Invariant: the dispatcher boundary accepts only detached, bounded canonical
# data, so caller-owned objects cannot mutate retained evidence after return.
def _detached_dispatch_outcome(value: Any) -> Any:
    _require_structural_report_bound(value, MAX_DISPATCH_OUTCOME_BYTES)
    _bounded_canonical_size(value, MAX_DISPATCH_OUTCOME_BYTES)
    return _detached(value, "slot outcome")


# Invariant: every accepted report has globally bounded canonical bytes and
# slot count across its envelope, every run, and every retained slot.
def _require_report_bound(report: dict[str, Any]) -> None:
    _require_structural_report_bound(report)
    runs = report.get("runs")
    _require(
        isinstance(runs, list),
        "TOPOLOGY_REPORT_INVALID",
        "topology report runs must be a list",
    )
    try:
        retained_bytes = _bounded_canonical_size(
            {**report, "runs": []}, MAX_TOPOLOGY_REPORT_BYTES
        )
        slot_count = 0
        for run in runs:
            _require(
                isinstance(run, dict) and isinstance(run.get("slots"), list),
                "TOPOLOGY_REPORT_INVALID",
                "topology report run must contain a slot list",
            )
            retained_bytes += _bounded_canonical_size(
                {**run, "slots": []},
                MAX_TOPOLOGY_REPORT_BYTES - retained_bytes,
            )
            for slot in run["slots"]:
                slot_count += 1
                _require(
                    slot_count <= MAX_TOPOLOGY_SLOTS,
                    "TOPOLOGY_REPORT_EXCEEDED",
                    "topology report exceeds its slot-count bound",
                )
                retained_bytes += _bounded_canonical_size(
                    slot, MAX_TOPOLOGY_REPORT_BYTES - retained_bytes
                )
    except ExperimentTopologyError:
        raise
    except (TypeError, ValueError, RecursionError) as exc:
        raise ExperimentTopologyError(
            "TOPOLOGY_REPORT_INVALID",
            "topology report is not bounded canonical JSON data",
        ) from exc


def _detached(value: Any, context: str) -> Any:
    try:
        return json.loads(canonical_json_bytes(value))
    except (TypeError, ValueError, RecursionError) as exc:
        raise ExperimentTopologyError(
            "TOPOLOGY_EVIDENCE_INVALID", f"{context} is not canonical JSON data"
        ) from exc


# Invariant: initial records resolve only from the pinned snapshot (no producer),
# while every new record resolves only for the exact request that admitted it.
def _resolve_projection(
    resolve_admitted: Callable[[dict[str, str], str | None], dict[str, Any]],
    reference: dict[str, str],
    producer_request_digest: str | None,
) -> dict[str, Any]:
    try:
        resolved = resolve_admitted(dict(reference), producer_request_digest)
    except Exception as exc:
        raise ExperimentTopologyError(
            "TOPOLOGY_EVIDENCE_UNAVAILABLE",
            "admitted evidence could not be resolved",
        ) from exc
    return _visible_projection(_detached(resolved, "resolved evidence"), reference)


def _require_bounded_context(value: list[dict[str, Any]]) -> None:
    _require(
        len(value) <= MAX_CONTEXT_RECORDS
        and len(canonical_json_bytes(value)) <= MAX_CONTEXT_BYTES,
        "TOPOLOGY_CONTEXT_EXCEEDED",
        "visible admitted evidence exceeds the experiment context bound",
    )


def _append_bounded_projection(
    context: list[dict[str, Any]], projection: dict[str, Any], encoded_size: int
) -> int:
    next_size = encoded_size + len(canonical_json_bytes(projection))
    if context:
        next_size += 1
    _require(
        len(context) < MAX_CONTEXT_RECORDS and next_size <= MAX_CONTEXT_BYTES,
        "TOPOLOGY_CONTEXT_EXCEEDED",
        "resolved admitted evidence exceeds the experiment context bound",
    )
    context.append(projection)
    return next_size


# Invariant: retained evidence bytes exactly match the canonical projection
# returned by the trusted resolver for the retained record identity.
def _require_canonical_projection(
    projection: Any,
    *,
    resolve_admitted: Callable[[dict[str, str], str | None], dict[str, Any]],
    producer_request_digest: str,
) -> dict[str, Any]:
    expected = {
        "record_id": projection.get("record_id"),
        "record_digest": projection.get("record_digest"),
    } if isinstance(projection, dict) else {}
    retained = _visible_projection(projection, expected)
    canonical = _resolve_projection(
        resolve_admitted,
        _record_reference(expected),
        producer_request_digest,
    )
    _require(
        canonical_json_bytes(retained) == canonical_json_bytes(canonical),
        "TOPOLOGY_EVIDENCE_MISMATCH",
        "retained evidence differs from its canonical admitted projection",
    )
    return retained


def _model_by_arm(manifest: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {model["arm_id"]: model for model in manifest["models"]}


def _arm_by_id(manifest: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {arm["arm_id"]: arm for arm in manifest["arms"]}


def _assignments(manifest: dict[str, Any], arm_id: str) -> list[dict[str, Any]]:
    topology = manifest["topology_contract"]
    if arm_id == "sequential-control":
        assignment = topology["sequential_assignment"]
        return [
            {
                "slot_id": assignment["slot_id"],
                "role": assignment["role"],
                "adapter": assignment["adapter"],
                "budget": budget,
            }
            for budget in assignment["iteration_budgets"]
        ]
    tools = next(
        item for item in topology["primary_pair_tool_assignments"] if item["arm_id"] == arm_id
    )
    roles = {item["slot_id"]: item["role"] for item in topology["primary_pair_roster"]}
    return [
        {
            "slot_id": slot["slot_id"],
            "role": roles[slot["slot_id"]],
            "adapter": slot["adapter"],
            "budget": slot["budget"],
        }
        for slot in tools["slots"]
    ]


# Invariant: the complete frozen schedule reserves enough report capacity for
# every maximum-size visible context, outcome-reference list, and projection
# before the first paid or otherwise externally visible dispatch occurs.
def _planned_retention_reservation(manifest: dict[str, Any]) -> tuple[int, int]:
    models = _model_by_arm(manifest)
    slots = 0
    retained_bytes = REPORT_ENVELOPE_RESERVE_BYTES
    maximum_references = (
        MAX_RECORD_REFERENCE_BYTES + 1
    ) * MAX_CONTEXT_RECORDS
    for block in manifest["allocation"]["blocks"]:
        for arm_id in block["arm_order"]:
            for assignment in _assignments(manifest, arm_id):
                slots += 1
                retained_bytes += (
                    2 * MAX_CONTEXT_BYTES
                    + maximum_references
                    + len(canonical_json_bytes(assignment["adapter"]))
                    + len(canonical_json_bytes(models[arm_id]))
                    + SLOT_FIXED_RESERVE_BYTES
                )
    return slots, retained_bytes


# Invariant: only request-bound outcomes and canonical resolver projections enter
# a report, and every visible record remains restricted to the frozen arm topology.
def execute_topology_schedule(
    *,
    manifest: dict[str, Any],
    initial_graph_snapshot: bytes,
    resolve_initial_snapshot: Callable[[bytes], list[dict[str, Any]]],
    dispatch: Callable[[dict[str, Any]], dict[str, Any]],
    resolve_admitted: Callable[[dict[str, str], str | None], dict[str, Any]],
    report_authentication_key: bytes,
    on_infrastructure_error: Callable[[Exception, dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    report_authentication_key = _report_authentication_key(
        report_authentication_key
    )
    manifest = validate_experiment_manifest(manifest)
    planned_slots, planned_retained_bytes = _planned_retention_reservation(manifest)
    _require(
        planned_slots <= MAX_TOPOLOGY_SLOTS,
        "TOPOLOGY_REPORT_EXCEEDED",
        "preregistered topology exceeds the retained slot-count bound",
    )
    _require(
        planned_retained_bytes <= MAX_TOPOLOGY_REPORT_BYTES,
        "TOPOLOGY_REPORT_EXCEEDED",
        "preregistered topology exceeds its worst-case retention reservation",
    )
    expected_snapshot = manifest["initial_context"]["graph_snapshot_digest"]
    _require(
        hashlib.sha256(initial_graph_snapshot).hexdigest() == expected_snapshot,
        "INITIAL_GRAPH_CHANGED",
        "initial graph snapshot differs from preregistration",
    )
    try:
        initial_evidence = _detached(
            resolve_initial_snapshot(bytes(initial_graph_snapshot)),
            "initial graph references",
        )
    except ExperimentTopologyError:
        raise
    except Exception as exc:
        raise ExperimentTopologyError(
            "TOPOLOGY_EVIDENCE_UNAVAILABLE",
            "initial graph snapshot could not be resolved",
        ) from exc
    _require(
        isinstance(initial_evidence, list) and len(initial_evidence) <= MAX_CONTEXT_RECORDS,
        "TOPOLOGY_EVIDENCE_INVALID",
        "initial evidence must be a bounded list",
    )
    initial = []
    initial_references: list[dict[str, str]] = []
    resolution_snapshot: dict[
        tuple[str, str, str | None], dict[str, Any]
    ] = {}
    initial_size = 2
    for reference in initial_evidence:
        validated = _record_reference(reference)
        projection = _resolve_projection(resolve_admitted, validated, None)
        initial_references.append(validated)
        resolution_snapshot[
            (validated["record_id"], validated["record_digest"], None)
        ] = _detached(projection, "captured initial evidence")
        initial_size = _append_bounded_projection(
            initial,
            projection,
            initial_size,
        )
    initial_ids = [(item["record_id"], item["record_digest"]) for item in initial]
    _require(
        len(initial_ids) == len(set(initial_ids))
        and len({item[0] for item in initial_ids}) == len(initial_ids),
        "TOPOLOGY_EVIDENCE_INVALID",
        "initial evidence contains duplicate record identifiers",
    )
    _require(
        len(canonical_json_bytes(initial)) <= MAX_CONTEXT_BYTES,
        "TOPOLOGY_EVIDENCE_INVALID",
        "initial evidence exceeds the context byte bound",
    )
    _require(
        initial_size * planned_slots
        <= MAX_TOPOLOGY_REPORT_BYTES - REPORT_ENVELOPE_RESERVE_BYTES,
        "TOPOLOGY_REPORT_EXCEEDED",
        "initial context would exceed the retained report byte bound",
    )

    digest = manifest_digest(manifest)
    arms = _arm_by_id(manifest)
    models = _model_by_arm(manifest)
    runs: list[dict[str, Any]] = []
    retained_slot_bytes = 0
    for block in manifest["allocation"]["blocks"]:
        for execution_position, arm_id in enumerate(block["arm_order"], start=1):
            arm = arms[arm_id]
            model = models[arm_id]
            shared: list[dict[str, Any]] = []
            private_by_slot: dict[str, list[dict[str, Any]]] = {}
            seen_ids = {item[0]: item[1] for item in initial_ids}
            charged = {key: 0 for key in arm["budget"]}
            failures = 0
            infrastructure_failures = 0
            slot_runs: list[dict[str, Any]] = []
            for iteration, assignment in enumerate(_assignments(manifest, arm_id), start=1):
                slot_id = assignment["slot_id"]
                if arm["kind"] == ARM_GRAPH_COORDINATION:
                    treatment = shared
                elif arm["kind"] in {ARM_INDEPENDENT_GROUP, ARM_SEQUENTIAL_CONTROL}:
                    treatment = private_by_slot.setdefault(slot_id, [])
                else:  # validated manifests make this unreachable.
                    raise ExperimentTopologyError("TOPOLOGY_INVALID", "unsupported arm topology")
                visible = [*initial, *treatment]
                _require_bounded_context(visible)
                request = {
                    "schema": TOPOLOGY_REQUEST_SCHEMA,
                    "request_digest": "",
                    "experiment_id": manifest["experiment_id"],
                    "manifest_digest": digest,
                    "block_id": block["block_id"],
                    "arm_id": arm_id,
                    "arm_kind": arm["kind"],
                    "execution_position": execution_position,
                    "iteration": iteration,
                    "slot_id": slot_id,
                    "role": assignment["role"],
                    "actor_id": f"{block['block_id']}-{arm_id}-{slot_id}",
                    "model": model,
                    "adapter": assignment["adapter"],
                    "budget": assignment["budget"],
                    "initial_graph_snapshot_digest": expected_snapshot,
                    "visible_admitted_evidence": visible,
                    "visible_context_digest": hashlib.sha256(canonical_json_bytes(visible)).hexdigest(),
                }
                request["request_digest"] = _request_digest(request)
                # Invariant: a dispatcher exception is retained as a fully
                # charged infrastructure slot; paid or attempted work never vanishes.
                failed_dispatch_outcome = None
                try:
                    dispatched = dispatch(_detached(request, "slot request"))
                except Exception as exc:
                    _notify_infrastructure_error(on_infrastructure_error, exc, request)
                    outcome = _infrastructure_outcome(
                        request["request_digest"],
                        assignment["budget"],
                        "DISPATCH_FAILED",
                    )
                else:
                    detached_outcome = None
                    try:
                        detached_outcome = _detached_dispatch_outcome(dispatched)
                        outcome, _ = _validate_dispatch_outcome(
                            detached_outcome,
                            request_digest=request["request_digest"],
                            budget=assignment["budget"],
                        )
                    except Exception as exc:
                        _notify_infrastructure_error(
                            on_infrastructure_error, exc, request
                        )
                        failed_dispatch_outcome = detached_outcome
                        outcome = _infrastructure_outcome(
                            request["request_digest"],
                            assignment["budget"],
                            "OUTCOME_VALIDATION_FAILED",
                        )
                outcome, slot_charge = _validate_outcome(
                    outcome,
                    request_digest=request["request_digest"],
                    budget=assignment["budget"],
                )
                for key, amount in slot_charge.items():
                    charged[key] += amount
                    _require(
                        charged[key] <= arm["budget"][key],
                        "EXPERIMENT_BUDGET_EXCEEDED",
                        f"arm exceeded aggregate {key} budget",
                    )
                admitted = []
                admitted_size = 2
                try:
                    for reference in outcome["admitted_evidence"]:
                        retained_reference = _record_reference(reference)
                        _require(
                            retained_reference["record_id"] not in seen_ids,
                            "TOPOLOGY_EVIDENCE_INVALID",
                            "an arm cannot readmit an existing record identifier",
                        )
                        projection = _resolve_projection(
                            resolve_admitted,
                            retained_reference,
                            request["request_digest"],
                        )
                        resolution_snapshot[
                            (
                                retained_reference["record_id"],
                                retained_reference["record_digest"],
                                request["request_digest"],
                            )
                        ] = _detached(projection, "captured admitted evidence")
                        seen_ids[projection["record_id"]] = projection["record_digest"]
                        admitted_size = _append_bounded_projection(
                            admitted, projection, admitted_size
                        )
                except Exception as exc:
                    _notify_infrastructure_error(on_infrastructure_error, exc, request)
                    failed_dispatch_outcome = outcome
                    outcome = _infrastructure_outcome(
                        request["request_digest"],
                        assignment["budget"],
                        "EVIDENCE_RESOLUTION_FAILED",
                        usage=outcome["usage"],
                    )
                    admitted = []
                if outcome["state"] == "FAILED":
                    failures += 1
                elif outcome["state"] == "INFRASTRUCTURE_FAILED":
                    infrastructure_failures += 1
                else:
                    treatment.extend(admitted)
                slot_run = {
                    "request": request,
                    "outcome": outcome,
                    "failed_dispatch_outcome": failed_dispatch_outcome,
                    "resolved_admitted_evidence": admitted,
                }
                retained_slot_bytes += len(canonical_json_bytes(slot_run)) + 1
                _require(
                    retained_slot_bytes
                    <= MAX_TOPOLOGY_REPORT_BYTES - REPORT_ENVELOPE_RESERVE_BYTES,
                    "TOPOLOGY_REPORT_EXCEEDED",
                    "topology report exceeds its aggregate byte bound",
                )
                slot_runs.append(slot_run)
                if (
                    failures > manifest["stopping_rule"]["failure_budget"]
                    or infrastructure_failures > 0
                ):
                    break
            runs.append(
                {
                    "block_id": block["block_id"],
                    "arm_id": arm_id,
                    "arm_kind": arm["kind"],
                    "execution_position": execution_position,
                    "charged_usage": charged,
                    "failure_count": failures,
                    "infrastructure_failure_count": infrastructure_failures,
                    "stopped_for_failure_budget": failures
                    > manifest["stopping_rule"]["failure_budget"],
                    "stopped_for_infrastructure_failure": infrastructure_failures > 0,
                    "slots": slot_runs,
                }
            )
    report = {
        "schema": TOPOLOGY_RUN_SCHEMA,
        "truth_label": TOPOLOGY_TRUTH_LABEL,
        "experiment_id": manifest["experiment_id"],
        "manifest_digest": digest,
        "initial_graph_snapshot_digest": expected_snapshot,
        "runs": runs,
        "report_digest": "",
        "report_mac": "",
    }
    _require_report_bound(report)
    report["report_digest"] = _report_digest(report)
    report["report_mac"] = _report_mac(report, report_authentication_key)

    # Invariant: final validation replays only evaluator-captured resolutions
    # from this execution. A later resolver outage cannot erase paid work; an
    # independent replay can still re-resolve the returned authenticated report.
    def resolve_captured_initial(snapshot: bytes) -> list[dict[str, str]]:
        _require(
            bytes(snapshot) == bytes(initial_graph_snapshot),
            "INITIAL_GRAPH_CHANGED",
            "captured initial graph snapshot differs from execution",
        )
        return _detached(initial_references, "captured initial references")

    def resolve_captured_admitted(
        reference: dict[str, str], producer_request_digest: str | None
    ) -> dict[str, Any]:
        validated = _record_reference(reference)
        key = (
            validated["record_id"],
            validated["record_digest"],
            producer_request_digest,
        )
        try:
            projection = resolution_snapshot[key]
        except KeyError as exc:
            raise ExperimentTopologyError(
                "TOPOLOGY_EVIDENCE_UNAVAILABLE",
                "captured admitted evidence is unavailable",
            ) from exc
        return _detached(projection, "captured admitted evidence")

    validated_report = validate_topology_report(
        report,
        manifest=manifest,
        initial_graph_snapshot=initial_graph_snapshot,
        resolve_initial_snapshot=resolve_captured_initial,
        resolve_admitted=resolve_captured_admitted,
        report_authentication_key=report_authentication_key,
    )
    return _ExecutedTopologyReport(
        validated_report,
        initial_graph_snapshot=initial_graph_snapshot,
        initial_references=initial_references,
        resolution_snapshot=resolution_snapshot,
    )


# Invariant: replay reconstructs evaluator-owned initial context and canonical
# evidence, then reproduces the frozen schedule, visibility, budgets, and stops.
def validate_topology_report(
    value: Any,
    *,
    manifest: dict[str, Any],
    initial_graph_snapshot: bytes,
    resolve_initial_snapshot: Callable[[bytes], list[dict[str, Any]]],
    resolve_admitted: Callable[[dict[str, str], str | None], dict[str, Any]],
    report_authentication_key: bytes,
) -> dict[str, Any]:
    report_authentication_key = _report_authentication_key(
        report_authentication_key
    )
    manifest = validate_experiment_manifest(manifest)
    report = _exact_keys(
        value,
        {
            "schema", "truth_label", "experiment_id", "manifest_digest",
            "initial_graph_snapshot_digest", "runs", "report_digest", "report_mac",
        },
        "topology report",
    )
    _require(
        report["schema"] == TOPOLOGY_RUN_SCHEMA
        and report["truth_label"] == TOPOLOGY_TRUTH_LABEL,
        "TOPOLOGY_REPORT_INVALID",
        "topology report uses an unsupported contract",
    )
    arms = _arm_by_id(manifest)
    models = _model_by_arm(manifest)
    expected_runs = [
        (block, position, arm_id)
        for block in manifest["allocation"]["blocks"]
        for position, arm_id in enumerate(block["arm_order"], start=1)
    ]
    _require(
        isinstance(report["runs"], list)
        and len(report["runs"]) == len(expected_runs),
        "TOPOLOGY_REPORT_INVALID",
        "topology report run schedule is incomplete",
    )
    preflight_slots = 0
    for run, (_, _, arm_id) in zip(report["runs"], expected_runs, strict=True):
        run = _exact_keys(
            run,
            {
                "block_id", "arm_id", "arm_kind", "execution_position", "charged_usage",
                "failure_count", "infrastructure_failure_count",
                "stopped_for_failure_budget", "stopped_for_infrastructure_failure",
                "slots",
            },
            "topology arm run",
        )
        assignments = _assignments(manifest, arm_id)
        _require(
            isinstance(run["slots"], list)
            and len(run["slots"]) <= len(assignments),
            "TOPOLOGY_REPORT_INVALID",
            "topology arm run has an invalid slot count",
        )
        preflight_slots += len(run["slots"])
        _require(
            preflight_slots <= MAX_TOPOLOGY_SLOTS,
            "TOPOLOGY_REPORT_EXCEEDED",
            "topology report exceeds its slot-count bound",
        )
        for slot in run["slots"]:
            slot = _exact_keys(
                slot,
                {"request", "outcome", "failed_dispatch_outcome", "resolved_admitted_evidence"},
                "slot run",
            )
            _require(
                isinstance(slot["request"], dict)
                and isinstance(slot["outcome"], dict)
                and (
                    slot["failed_dispatch_outcome"] is None
                    or isinstance(
                        slot["failed_dispatch_outcome"], (dict, list, str, int, float, bool)
                    )
                )
                and isinstance(slot["resolved_admitted_evidence"], list),
                "TOPOLOGY_REPORT_INVALID",
                "slot run has invalid retained value types",
            )
    _require_report_bound(report)
    _sha256(report["report_digest"], "topology report digest")
    _sha256(report["report_mac"], "topology report authentication tag")
    _require(
        hmac.compare_digest(report["report_digest"], _report_digest(report)),
        "TOPOLOGY_REPORT_INVALID",
        "topology report digest mismatch",
    )
    _require(
        hmac.compare_digest(
            report["report_mac"],
            _report_mac(report, report_authentication_key),
        ),
        "TOPOLOGY_AUTHENTICATION_INVALID",
        "topology report authentication failed",
    )
    expected_manifest_digest = manifest_digest(manifest)
    _require(
        report["experiment_id"] == manifest["experiment_id"]
        and report["manifest_digest"] == expected_manifest_digest
        and report["initial_graph_snapshot_digest"]
        == manifest["initial_context"]["graph_snapshot_digest"],
        "TOPOLOGY_REPORT_MISMATCH",
        "topology report differs from its preregistered experiment",
    )
    _require(
        hashlib.sha256(initial_graph_snapshot).hexdigest()
        == report["initial_graph_snapshot_digest"],
        "INITIAL_GRAPH_CHANGED",
        "initial graph snapshot differs from the retained report",
    )
    try:
        initial_references = _detached(
            resolve_initial_snapshot(bytes(initial_graph_snapshot)),
            "initial graph references",
        )
    except ExperimentTopologyError:
        raise
    except Exception as exc:
        raise ExperimentTopologyError(
            "TOPOLOGY_EVIDENCE_UNAVAILABLE",
            "initial graph snapshot could not be resolved",
        ) from exc
    _require(
        isinstance(initial_references, list)
        and len(initial_references) <= MAX_CONTEXT_RECORDS,
        "TOPOLOGY_EVIDENCE_INVALID",
        "initial graph references must be a bounded list",
    )
    expected_initial_context: list[dict[str, Any]] = []
    expected_initial_size = 2
    for reference in initial_references:
        expected_initial_size = _append_bounded_projection(
            expected_initial_context,
            _resolve_projection(
                resolve_admitted, _record_reference(reference), None
            ),
            expected_initial_size,
        )
    expected_initial_ids = [
        (item["record_id"], item["record_digest"])
        for item in expected_initial_context
    ]
    _require(
        len(expected_initial_ids) == len(set(expected_initial_ids))
        and len({item[0] for item in expected_initial_ids})
        == len(expected_initial_ids),
        "TOPOLOGY_EVIDENCE_INVALID",
        "initial graph context contains duplicate record identifiers",
    )
    _require_bounded_context(expected_initial_context)
    for run, (block, position, arm_id) in zip(report["runs"], expected_runs, strict=True):
        run = _exact_keys(
            run,
            {
                "block_id", "arm_id", "arm_kind", "execution_position", "charged_usage",
                "failure_count", "infrastructure_failure_count",
                "stopped_for_failure_budget", "stopped_for_infrastructure_failure", "slots",
            },
            "topology arm run",
        )
        arm = arms[arm_id]
        _require(
            type(run["execution_position"]) is int
            and type(run["failure_count"]) is int
            and type(run["infrastructure_failure_count"]) is int
            and type(run["stopped_for_failure_budget"]) is bool
            and type(run["stopped_for_infrastructure_failure"]) is bool,
            "TOPOLOGY_REPORT_INVALID",
            "topology arm summary uses invalid scalar types",
        )
        _require(
            run["block_id"] == block["block_id"]
            and run["arm_id"] == arm_id
            and run["arm_kind"] == arm["kind"]
            and run["execution_position"] == position,
            "TOPOLOGY_REPORT_MISMATCH",
            "topology arm run changed the preregistered schedule",
        )
        assignments = _assignments(manifest, arm_id)
        _require(
            isinstance(run["slots"], list) and len(run["slots"]) <= len(assignments),
            "TOPOLOGY_REPORT_INVALID",
            "topology arm run has an invalid slot count",
        )
        treatment: list[dict[str, Any]] = []
        charged = {key: 0 for key in arm["budget"]}
        reported_charge = _exact_keys(
            run["charged_usage"], set(arm["budget"]), "charged usage"
        )
        _require(
            all(type(amount) is int and amount >= 0 for amount in reported_charge.values()),
            "TOPOLOGY_REPORT_INVALID",
            "charged usage must contain nonnegative integers",
        )
        failures = 0
        infrastructure_failures = 0
        seen_ids: dict[str, str] | None = None
        for iteration, (slot, assignment) in enumerate(
            zip(run["slots"], assignments, strict=False), start=1
        ):
            slot = _exact_keys(
                slot,
                {"request", "outcome", "failed_dispatch_outcome", "resolved_admitted_evidence"},
                "slot run",
            )
            request = _exact_keys(slot["request"], REQUEST_KEYS, "slot request")
            _require(
                request["schema"] == TOPOLOGY_REQUEST_SCHEMA
                and request["request_digest"] == _request_digest(request),
                "TOPOLOGY_REPORT_INVALID",
                "slot request digest or schema is invalid",
            )
            _require(
                type(request["execution_position"]) is int
                and type(request["iteration"]) is int,
                "TOPOLOGY_REPORT_INVALID",
                "slot request positions must be integers",
            )
            expected_actor = f"{block['block_id']}-{arm_id}-{assignment['slot_id']}"
            _require(
                request["experiment_id"] == manifest["experiment_id"]
                and request["manifest_digest"] == expected_manifest_digest
                and request["block_id"] == block["block_id"]
                and request["arm_id"] == arm_id
                and request["arm_kind"] == arm["kind"]
                and request["execution_position"] == position
                and request["iteration"] == iteration
                and request["slot_id"] == assignment["slot_id"]
                and request["role"] == assignment["role"]
                and request["actor_id"] == expected_actor
                and request["model"] == models[arm_id]
                and request["adapter"] == assignment["adapter"]
                and request["budget"] == assignment["budget"]
                and request["initial_graph_snapshot_digest"]
                == report["initial_graph_snapshot_digest"],
                "TOPOLOGY_REPORT_MISMATCH",
                "slot request changed its preregistered assignment",
            )
            visible = request["visible_admitted_evidence"]
            _require(isinstance(visible, list), "TOPOLOGY_REPORT_INVALID", "slot context must be a list")
            _require_bounded_context(visible)
            _require(
                request["visible_context_digest"]
                == hashlib.sha256(canonical_json_bytes(visible)).hexdigest(),
                "TOPOLOGY_REPORT_INVALID",
                "slot visible-context digest mismatch",
            )
            if seen_ids is None:
                seen_ids = {
                    item["record_id"]: item["record_digest"]
                    for item in expected_initial_context
                }
            expected_visible = [*expected_initial_context, *treatment]
            _require(
                visible == expected_visible,
                "TOPOLOGY_ISOLATION_VIOLATION",
                "slot received evidence outside its arm topology",
            )
            outcome, slot_charge = _validate_outcome(
                slot["outcome"],
                request_digest=request["request_digest"],
                budget=assignment["budget"],
            )
            resolved = slot["resolved_admitted_evidence"]
            failed_dispatch_outcome = slot["failed_dispatch_outcome"]
            if outcome["reason_code"] == "DISPATCH_FAILED":
                _require(
                    outcome == _infrastructure_outcome(
                        request["request_digest"],
                        assignment["budget"],
                        "DISPATCH_FAILED",
                    )
                    and failed_dispatch_outcome is None
                    and not resolved,
                    "TOPOLOGY_REPORT_INVALID",
                    "dispatch failure does not use the canonical full charge",
                )
            elif outcome["reason_code"] == "EVIDENCE_RESOLUTION_FAILED":
                raw_outcome, _ = _validate_outcome(
                    failed_dispatch_outcome,
                    request_digest=request["request_digest"],
                    budget=assignment["budget"],
                )
                replay_seen = dict(seen_ids)
                resolution_failed = False
                replay_admitted: list[dict[str, Any]] = []
                replay_size = 2
                try:
                    for reference in raw_outcome["admitted_evidence"]:
                        retained_reference = _record_reference(reference)
                        _require(
                            retained_reference["record_id"] not in replay_seen,
                            "TOPOLOGY_EVIDENCE_INVALID",
                            "an arm cannot readmit an existing record identifier",
                        )
                        projection = _resolve_projection(
                            resolve_admitted,
                            retained_reference,
                            request["request_digest"],
                        )
                        replay_seen[projection["record_id"]] = projection["record_digest"]
                        replay_size = _append_bounded_projection(
                            replay_admitted, projection, replay_size
                        )
                except ExperimentTopologyError:
                    resolution_failed = True
                _require(
                    raw_outcome["state"] == "COMPLETED"
                    and bool(raw_outcome["admitted_evidence"])
                    and resolution_failed
                    and outcome["state"] == "INFRASTRUCTURE_FAILED"
                    and outcome["usage"] == raw_outcome["usage"]
                    and not resolved,
                    "TOPOLOGY_REPORT_INVALID",
                    "resolver failure is not reproducible from its original dispatch outcome",
                )
            elif outcome["reason_code"] == "OUTCOME_VALIDATION_FAILED":
                validation_failed = False
                try:
                    _validate_dispatch_outcome(
                        failed_dispatch_outcome,
                        request_digest=request["request_digest"],
                        budget=assignment["budget"],
                    )
                except ExperimentTopologyError:
                    validation_failed = True
                _require(
                    validation_failed
                    and outcome == _infrastructure_outcome(
                        request["request_digest"],
                        assignment["budget"],
                        "OUTCOME_VALIDATION_FAILED",
                    )
                    and not resolved,
                    "TOPOLOGY_REPORT_INVALID",
                    "outcome validation failure is not reproducible or fully charged",
                )
            else:
                _require(
                    failed_dispatch_outcome is None,
                    "TOPOLOGY_REPORT_INVALID",
                    "slot retained unexpected failed dispatch evidence",
                )
            _require(
                isinstance(resolved, list)
                and len(resolved) == len(outcome["admitted_evidence"]),
                "TOPOLOGY_REPORT_INVALID",
                "resolved evidence count differs from the retained outcome",
            )
            for projection, reference in zip(
                resolved, outcome["admitted_evidence"], strict=True
            ):
                canonical = _require_canonical_projection(
                    projection,
                    resolve_admitted=resolve_admitted,
                    producer_request_digest=request["request_digest"],
                )
                _require(
                    canonical["record_id"] == reference["record_id"]
                    and canonical["record_digest"] == reference["record_digest"],
                    "TOPOLOGY_EVIDENCE_MISMATCH",
                    "resolved evidence differs from the retained outcome",
                )
                _require(
                    projection["record_id"] not in seen_ids,
                    "TOPOLOGY_REPORT_INVALID",
                    "topology report readmits an existing record identifier",
                )
                seen_ids[projection["record_id"]] = projection["record_digest"]
            _require_bounded_context(resolved)
            for key, amount in slot_charge.items():
                charged[key] += amount
            if outcome["state"] == "FAILED":
                failures += 1
            elif outcome["state"] == "INFRASTRUCTURE_FAILED":
                infrastructure_failures += 1
            elif arm["kind"] in {ARM_GRAPH_COORDINATION, ARM_SEQUENTIAL_CONTROL}:
                treatment.extend(resolved)
            _require(
                (
                    failures <= manifest["stopping_rule"]["failure_budget"]
                    and infrastructure_failures == 0
                )
                or iteration == len(run["slots"]),
                "TOPOLOGY_REPORT_INVALID",
                "topology report contains a slot after its stopping threshold",
            )
        expected_stopped = failures > manifest["stopping_rule"]["failure_budget"]
        expected_infrastructure_stop = infrastructure_failures > 0
        _require(
            reported_charge == charged
            and run["failure_count"] == failures
            and run["infrastructure_failure_count"] == infrastructure_failures
            and run["stopped_for_failure_budget"] is expected_stopped
            and run["stopped_for_infrastructure_failure"] is expected_infrastructure_stop
            and (
                len(run["slots"]) == len(assignments)
                or expected_stopped
                or expected_infrastructure_stop
            ),
            "TOPOLOGY_REPORT_INVALID",
            "topology arm summary differs from its slots",
        )
    return report


# Invariant: retention creates one private append-only report, flushes its bytes
# and directory entry durably, and never replaces an existing destination.
def retain_topology_report(
    path: Path,
    report: dict[str, Any],
    *,
    manifest: dict[str, Any],
    initial_graph_snapshot: bytes,
    report_authentication_key: bytes,
) -> None:
    _require(
        isinstance(report, _ExecutedTopologyReport),
        "TOPOLOGY_CAPTURE_UNAVAILABLE",
        "topology retention requires the evaluator-captured execution report",
    )
    resolve_initial_snapshot, resolve_admitted = report.retention_resolvers()
    report = validate_topology_report(
        report,
        manifest=manifest,
        initial_graph_snapshot=initial_graph_snapshot,
        resolve_initial_snapshot=resolve_initial_snapshot,
        resolve_admitted=resolve_admitted,
        report_authentication_key=report_authentication_key,
    )
    parent = path.parent
    directory_flags = os.O_RDONLY | os.O_DIRECTORY
    if hasattr(os, "O_NOFOLLOW"):
        directory_flags |= os.O_NOFOLLOW
    try:
        directory = os.open(parent, directory_flags)
    except OSError as exc:
        raise ExperimentTopologyError(
            "TOPOLOGY_OUTPUT_INVALID", "topology report parent cannot be opened safely"
        ) from exc
    temporary_name = f".{path.name}.{os.getpid()}.{secrets.token_hex(8)}.tmp"
    descriptor = -1
    try:
        metadata = os.fstat(directory)
        _require(
            metadata.st_uid == os.geteuid() and not metadata.st_mode & 0o077,
            "TOPOLOGY_OUTPUT_INVALID",
            "topology report parent must be private and operator-owned",
        )
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        descriptor = os.open(temporary_name, flags, 0o600, dir_fd=directory)
        try:
            with os.fdopen(descriptor, "wb", closefd=False) as handle:
                handle.write(canonical_json_bytes(report))
                handle.flush()
                os.fsync(handle.fileno())
            written = os.fstat(descriptor)
            named = os.stat(temporary_name, dir_fd=directory, follow_symlinks=False)
            _require(
                stat.S_ISREG(named.st_mode)
                and (named.st_dev, named.st_ino) == (written.st_dev, written.st_ino),
                "TOPOLOGY_OUTPUT_INVALID",
                "temporary topology report identity changed",
            )
            os.link(
                temporary_name,
                path.name,
                src_dir_fd=directory,
                dst_dir_fd=directory,
                follow_symlinks=False,
            )
            retained = os.stat(path.name, dir_fd=directory, follow_symlinks=False)
            named = os.stat(temporary_name, dir_fd=directory, follow_symlinks=False)
            if (
                not stat.S_ISREG(retained.st_mode)
                or (retained.st_dev, retained.st_ino) != (written.st_dev, written.st_ino)
                or (named.st_dev, named.st_ino) != (written.st_dev, written.st_ino)
            ):
                try:
                    os.unlink(path.name, dir_fd=directory)
                except FileNotFoundError:
                    pass
                raise ExperimentTopologyError(
                    "TOPOLOGY_OUTPUT_INVALID",
                    "topology report publication changed file identity",
                )
        except FileExistsError as exc:
            raise ExperimentTopologyError(
                "TOPOLOGY_OUTPUT_EXISTS", "topology report is append-only and already exists"
            ) from exc
        finally:
            if descriptor >= 0:
                os.close(descriptor)
            try:
                os.unlink(temporary_name, dir_fd=directory)
            except FileNotFoundError as exc:
                raise ExperimentTopologyError(
                    "TOPOLOGY_OUTPUT_INVALID",
                    "temporary topology report disappeared before cleanup",
                ) from exc
        os.fsync(directory)
    except ExperimentTopologyError:
        raise
    except OSError as exc:
        raise ExperimentTopologyError(
            "TOPOLOGY_OUTPUT_INVALID", "topology report could not be retained"
        ) from exc
    finally:
        os.close(directory)

from __future__ import annotations

import dataclasses
import enum
import hashlib
import json
import math
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path
from typing import Any, Callable, Sequence

from .core import (
    CampaignError,
    InfrastructureError,
    canonical_json_bytes,
    classify_paths,
    find_tool,
    git,
    host_facts,
    load_json,
    load_results,
    sha256_bytes,
    sha256_file,
    source_file_set_identity,
    validate_campaign,
    validate_results_for_campaign,
    verify_source,
)
from .research_graph import (
    RECORD_ID_RE,
    reserved_hosted_agent_id,
    ResearchGraphError,
    append_research_record,
    append_research_record_at,
    campaign_digest,
    commit_research_graph_snapshot,
    commit_research_graph_snapshot_at,
    load_research_graph,
    make_research_record,
    redact_host_local_paths,
    reproduction_measurements_match,
    read_research_graph_snapshot,
    read_research_graph_snapshot_at,
    validate_research_graph_snapshot,
    visible_research_records,
)
from .supervision import (
    FIXED_ENVIRONMENT,
    SUPERVISOR_SCHEMA_VERSION,
    SupervisorError,
    SupervisorProcessResult,
    SupervisorStatus,
    run_systemd_supervised,
    supervisor_contract,
    supervisor_profile_digest,
    validate_supervisor_profile,
)
from .adapter_closure import (
    AdapterClosureError,
    closure_contains_executable,
    verify_adapter_dependency_closure,
)


COORDINATION_SCHEMA_VERSION = 4
LEGACY_COORDINATION_SCHEMA_VERSION = 3
MARGIN_POLICY = "RELATIVE_MAD_2X"
COORDINATION_TRUTH_LABEL = "RESEARCH_ONLY_NOT_PROMOTED"
AGENT_RESPONSE_SCHEMA = "provably-fast.agent-response.v1"
STAGED_AGENT_SCHEMA = Path(".pvfast-control/agent-response-v1.json")
# v4: every adapter run natively carries run_id/work_id (required) plus
# attempt_id/patch_digest (required once a role produced them), so retained
# cleanup evidence is jointly bound to the exact run, work, attempt and patch
# without synthesizing identity at the verification side.
COORDINATOR_RECEIPT_SCHEMA = "provably-fast.coordinator-receipt.v4"
BLINDNESS_BOUNDARY = "PROMPT_CONTEXT_ONLY"
COORDINATOR_IDENTITY_FILES = (
    "scripts/lab.py",
    "pvfast_lab/__init__.py",
    "pvfast_lab/__main__.py",
    "pvfast_lab/coordination.py",
    "pvfast_lab/cli.py",
    "pvfast_lab/core.py",
    "pvfast_lab/research_graph.py",
    "pvfast_lab/supervision.py",
    "schemas/agent-response-v1.json",
)
SEEDED_ROLE_ORDER = (
    "SEEDED_EXPLORER",
    "ADVERSARIAL_FALSIFIER",
    "BLIND_EXPLORER",
)
OPEN_ENDED_ROLE_ORDER = (
    "OPEN_EXPLORER",
    "ADVERSARIAL_FALSIFIER",
    "BLIND_EXPLORER",
)
RESEARCH_MODES = frozenset({"HUMAN_SEEDED", "OPEN_ENDED"})
ADAPTER_KINDS = frozenset({"CODEX_JSONL", "CLAUDE_STREAM_JSON", "GENERIC_JSONL"})
MAX_AGENT_OUTPUT_BYTES = 2_000_000
MAX_AGENT_EVENTS = 10_000
MAX_AGENT_RESPONSE_BYTES = 32_768
MAX_AGENT_PROMPT_BYTES = 1_000_000
MAX_PATCH_BYTES = 2_000_000
MAX_COORDINATOR_RECEIPT_BYTES = 8_000_000
MAX_REPRODUCTION_FAILURE_CHARS = 1000
SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$")
MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 .:_/+~-]{0,127}$")


class CoordinationError(ValueError):
    pass


AdapterProcessStatus = SupervisorStatus


@dataclasses.dataclass(frozen=True)
class AdapterResult:
    proposal: dict[str, Any] | None
    executable: dict[str, Any]
    output_digest: str
    event_count: int
    duration_seconds: float
    completed_at: str = ""
    artifacts: tuple[dict[str, str], ...] = ()
    executed_argv: tuple[str, ...] = ()
    process_status: AdapterProcessStatus = AdapterProcessStatus.COMPLETED
    returncode: int = 0
    supervisor: dict[str, Any] | None = None
    # Provider-reported or fixture-owned usage for this exact execution. None
    # means unknown and must never be converted into a measured zero.
    model_tokens: int | None = None


class AdapterEvidenceError(CoordinationError):
    def __init__(self, message: str, evidence: AdapterResult, *, fatal: bool = False):
        super().__init__(message)
        self.evidence = evidence
        self.fatal = fatal


class CoordinationState(str, enum.Enum):
    EVALUATED = "EVALUATED"
    COORDINATION_FAILED = "COORDINATION_FAILED"


class EvaluatorStatus(str, enum.Enum):
    RESEARCH_CANDIDATE = "RESEARCH_CANDIDATE"
    VALID_NOT_FASTER = "VALID_NOT_FASTER"
    REJECTED = "REJECTED"
    INFRASTRUCTURE_FAILED = "INFRASTRUCTURE_FAILED"


@dataclasses.dataclass(frozen=True)
class RoleOutcome:
    actor_id: str
    role: str
    lead_id: str | None
    attempt_id: str | None
    coordination_state: CoordinationState
    evaluator_status: EvaluatorStatus | None
    reason: str


@dataclasses.dataclass(frozen=True)
class AdapterRunEvidence:
    actor_id: str
    role: str
    adapter_kind: str
    executable: dict[str, Any]
    output_digest: str
    event_count: int
    duration_seconds: float
    completed_at: str
    patch_digest: str | None
    lead_id: str | None
    attempt_id: str | None
    artifacts: tuple[dict[str, str], ...]
    executed_argv: tuple[str, ...]
    campaign_identity: dict[str, Any]
    edit_policy_identity: dict[str, Any]
    host: dict[str, Any]
    runner_identity: dict[str, Any]
    process_status: AdapterProcessStatus
    returncode: int
    supervisor: dict[str, Any]
    model_tokens: int | None
    # Native identity binding (receipt v4): the coordination run and the
    # reserved work this execution belongs to. Required on every run so
    # retained cleanup evidence is jointly bound without synthesis.
    run_id: str
    work_id: str


def _require_keys(value: Any, required: set[str], context: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise CoordinationError(f"{context} must be an object")
    missing = required - value.keys()
    unknown = value.keys() - required
    if missing or unknown:
        raise CoordinationError(
            f"{context} keys mismatch; missing={sorted(missing)}, unknown={sorted(unknown)}"
        )
    return value


def _bounded_text(value: Any, context: str, maximum: int) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > maximum:
        raise CoordinationError(f"{context} must contain at most {maximum} characters")
    if any(ord(character) < 32 and character not in "\n\t" for character in value):
        raise CoordinationError(f"{context} contains control characters")
    return value


def _safe_id(value: Any, context: str) -> str:
    if not isinstance(value, str) or SAFE_ID_RE.fullmatch(value) is None:
        raise CoordinationError(f"invalid {context}")
    return value


def _journal_run_id(value: Any) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
    ):
        raise CoordinationError("invalid run_id")
    return value


def _validate_adapter(value: Any, context: str) -> dict[str, Any]:
    adapter = _require_keys(value, {"kind", "command"}, context)
    if adapter["kind"] not in ADAPTER_KINDS:
        raise CoordinationError(f"unsupported {context} kind")
    command = adapter["command"]
    if not isinstance(command, list) or not command or len(command) > 32:
        raise CoordinationError(f"{context} command must be a bounded argv array")
    if not all(isinstance(token, str) and token and "\0" not in token for token in command):
        raise CoordinationError(f"{context} command contains an invalid token")
    if adapter["kind"] == "CODEX_JSONL" and command != ["codex"]:
        raise CoordinationError("Codex adapter command must be exactly ['codex']")
    if adapter["kind"] == "CLAUDE_STREAM_JSON" and command != ["claude"]:
        raise CoordinationError("Claude adapter command must be exactly ['claude']")
    if adapter["kind"] == "GENERIC_JSONL" and len(command) != 1:
        raise CoordinationError(
            "generic adapters must be one self-contained executable with no arguments"
        )
    return adapter


def _reserved_actor_id(actor_id: str) -> bool:
    # Hosted executors and agt_ grant instances are named only by the server;
    # a lab actor with either name would see their private records (internal #345).
    return reserved_hosted_agent_id(actor_id) or actor_id.startswith("agt_")


def validate_coordination_plan(plan: Any, campaign: dict[str, Any]) -> dict[str, Any]:
    """Accept only bounded plans with fixed selection policy and distinct actors."""
    if not isinstance(plan, dict) or type(plan.get("schema_version")) is not int:
        raise CoordinationError("unsupported coordination plan schema")
    version = plan["schema_version"]
    if version not in {LEGACY_COORDINATION_SCHEMA_VERSION, COORDINATION_SCHEMA_VERSION}:
        raise CoordinationError("unsupported coordination plan schema")
    finalist_fields = (
        {"reproducer"}
        if version == LEGACY_COORDINATION_SCHEMA_VERSION
        else {"reproducers", "finalist_rule"}
    )
    plan = _require_keys(
        plan,
        {
            "schema_version",
            "truth_label",
            "campaign_id",
            "campaign_digest",
            "research_mode",
            "seed_record_id",
            "roles",
            "synthesizer",
            "budget",
            "supervisor",
        } | finalist_fields,
        "coordination plan",
    )
    if plan["truth_label"] != COORDINATION_TRUTH_LABEL:
        raise CoordinationError("coordination plan must remain research-only")
    if plan["campaign_id"] != campaign["campaign_id"]:
        raise CoordinationError("coordination plan belongs to another campaign")
    if plan["campaign_digest"] != campaign_digest(campaign):
        raise CoordinationError("coordination plan uses a stale campaign digest")
    if plan["research_mode"] not in RESEARCH_MODES:
        raise CoordinationError("unsupported research_mode")
    if plan["research_mode"] == "HUMAN_SEEDED":
        if (
            not isinstance(plan["seed_record_id"], str)
            or RECORD_ID_RE.fullmatch(plan["seed_record_id"]) is None
        ):
            raise CoordinationError("human-seeded coordination requires a valid seed_record_id")
    elif plan["seed_record_id"] is not None:
        raise CoordinationError("open-ended coordination must not carry a seed_record_id")

    budget = _require_keys(
        plan["budget"],
        {"attempts_per_role", "wall_seconds_per_role", "max_output_bytes", "publication_slots_per_role"},
        "coordination budget",
    )
    if budget["attempts_per_role"] != 1 or budget["publication_slots_per_role"] != 1:
        raise CoordinationError("launch coordination requires one attempt and publication slot per role")
    if type(budget["wall_seconds_per_role"]) is not int or not 60 <= budget["wall_seconds_per_role"] <= 7200:
        raise CoordinationError("wall_seconds_per_role must be in [60, 7200]")
    if type(budget["max_output_bytes"]) is not int or not 8192 <= budget["max_output_bytes"] <= MAX_AGENT_OUTPUT_BYTES:
        raise CoordinationError("max_output_bytes is outside the launch bound")
    try:
        validate_supervisor_profile(
            plan["supervisor"],
            wall_seconds=budget["wall_seconds_per_role"],
            max_output_bytes=budget["max_output_bytes"],
        )
    except SupervisorError as exc:
        raise CoordinationError(f"invalid supervisor profile: {exc}") from exc

    roles = plan["roles"]
    required_role_order = (
        SEEDED_ROLE_ORDER
        if plan["research_mode"] == "HUMAN_SEEDED"
        else OPEN_ENDED_ROLE_ORDER
    )
    if not isinstance(roles, list) or len(roles) != len(required_role_order):
        raise CoordinationError("coordination plan must contain the three fixed launch roles")
    actor_ids: set[str] = set()
    islands: set[str] = set()
    for expected_role, raw in zip(required_role_order, roles, strict=True):
        role = _require_keys(raw, {"actor_id", "role", "model", "island_id", "adapter"}, expected_role)
        if role["role"] != expected_role:
            raise CoordinationError("coordination roles are not in the fixed round-robin order")
        _safe_id(role["actor_id"], "role actor_id")
        if _reserved_actor_id(role["actor_id"]):
            raise CoordinationError("hosted-agent and agt_ ids are reserved for the hosted evaluator")
        _safe_id(role["island_id"], "role island_id")
        if role["actor_id"] in actor_ids or role["island_id"] in islands:
            raise CoordinationError("coordination actors and islands must be unique")
        actor_ids.add(role["actor_id"])
        islands.add(role["island_id"])
        if not isinstance(role["model"], str) or MODEL_RE.fullmatch(role["model"]) is None:
            raise CoordinationError("role model must be bounded self-reported text")
        _validate_adapter(role["adapter"], f"{expected_role} adapter")

    if version == LEGACY_COORDINATION_SCHEMA_VERSION:
        reproducers = [plan["reproducer"]]
    else:
        finalist_rule = _require_keys(
            plan["finalist_rule"], {"top_k", "margin_policy"}, "finalist_rule"
        )
        if type(finalist_rule["top_k"]) is not int or finalist_rule["top_k"] not in {2, 3}:
            raise CoordinationError("finalist_rule.top_k must be 2 or 3")
        if finalist_rule["margin_policy"] != MARGIN_POLICY:
            raise CoordinationError("unsupported finalist margin policy")
        reproducers = plan["reproducers"]
        if not isinstance(reproducers, list) or len(reproducers) != finalist_rule["top_k"]:
            raise CoordinationError("one independent reproducer is required per finalist slot")
    synthesizer = _require_keys(plan["synthesizer"], {"actor_id", "model"}, "synthesizer")
    for context, raw in [
        *((f"reproducers[{index}]", actor) for index, actor in enumerate(reproducers)),
        ("synthesizer", synthesizer),
    ]:
        actor = _require_keys(raw, {"actor_id", "model"}, context)
        _safe_id(actor["actor_id"], f"{context} actor_id")
        if _reserved_actor_id(actor["actor_id"]):
            raise CoordinationError("hosted-agent and agt_ ids are reserved for the hosted evaluator")
        if actor["actor_id"] in actor_ids:
            raise CoordinationError(f"{context} must be independent from all role actors")
        actor_ids.add(actor["actor_id"])
        if not isinstance(actor["model"], str) or MODEL_RE.fullmatch(actor["model"]) is None:
            raise CoordinationError(f"{context} model must be bounded self-reported text")
    return plan


def coordination_contract() -> dict[str, Any]:
    return {
        "schema_version": COORDINATION_SCHEMA_VERSION,
        "supported_plan_versions": [LEGACY_COORDINATION_SCHEMA_VERSION, COORDINATION_SCHEMA_VERSION],
        "max_reproductions": 3,
        "margin_policy": MARGIN_POLICY,
        "truth_label": COORDINATION_TRUTH_LABEL,
        "research_modes": sorted(RESEARCH_MODES),
        "role_orders": {
            "HUMAN_SEEDED": list(SEEDED_ROLE_ORDER),
            "OPEN_ENDED": list(OPEN_ENDED_ROLE_ORDER),
        },
        "adapter_kinds": sorted(ADAPTER_KINDS),
        "attempts_per_role": 1,
        "publication_slots_per_role": 1,
        "scheduling": "ROUND_ROBIN",
        "strict_promotion_authority": False,
        "private_reasoning_retained": False,
        "blindness_boundary": BLINDNESS_BOUNDARY,
        "strong_filesystem_blindness": False,
        "supervisor": supervisor_contract(),
    }


def _proposal_schema_path(lab_root: Path) -> Path:
    path = lab_root / "schemas" / "agent-response-v1.json"
    if not path.is_file() or path.is_symlink():
        raise InfrastructureError("agent response schema is unavailable")
    return path


def _stage_proposal_schema(lab_root: Path, worktree: Path) -> Path:
    """Copy the bound response schema into the only tree visible to the agent."""
    source = _proposal_schema_path(lab_root)
    destination = worktree / STAGED_AGENT_SCHEMA
    destination.parent.mkdir(mode=0o700)
    descriptor = os.open(
        destination,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
        0o400,
    )
    try:
        with os.fdopen(descriptor, "wb", closefd=True) as handle:
            handle.write(source.read_bytes())
            handle.flush()
            os.fsync(handle.fileno())
        directory = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    except BaseException:
        destination.unlink(missing_ok=True)
        raise
    return destination


def adapter_command(
    adapter: dict[str, Any], *, model: str, worktree: Path, lab_root: Path
) -> list[str]:
    executable = str(find_tool(adapter["command"][0]))
    if adapter["kind"] == "CODEX_JSONL":
        schema = _stage_proposal_schema(lab_root, worktree)
        return [
            executable,
            "exec",
            "--json",
            "--ephemeral",
            "--ignore-user-config",
            "--ignore-rules",
            "--skip-git-repo-check",
            "--sandbox",
            "workspace-write",
            "--config",
            'approval_policy="never"',
            "--output-schema",
            str(schema),
            "--model",
            model,
            "--cd",
            str(worktree),
            "-",
        ]
    if adapter["kind"] == "CLAUDE_STREAM_JSON":
        schema_text = _proposal_schema_path(lab_root).read_text(encoding="utf-8")
        return [
            executable,
            "--bare",
            "--print",
            "--output-format",
            "stream-json",
            "--permission-mode",
            "acceptEdits",
            "--no-session-persistence",
            "--model",
            model,
            "--json-schema",
            schema_text,
            "-",
        ]
    if adapter["kind"] == "GENERIC_JSONL" and len(adapter["command"]) == 1:
        return [executable]
    raise CoordinationError("unsupported adapter command")


def _validate_agent_proposal(value: Any) -> dict[str, Any]:
    proposal = _require_keys(
        value,
        {"schema_version", "title", "summary", "hypothesis", "mechanism", "expected_effect", "test_plan"},
        "agent proposal",
    )
    if proposal["schema_version"] != AGENT_RESPONSE_SCHEMA:
        raise CoordinationError("unsupported agent response schema")
    for key, maximum in (
        ("title", 160),
        ("summary", 1200),
        ("hypothesis", 1200),
        ("mechanism", 1200),
        ("expected_effect", 800),
        ("test_plan", 1200),
    ):
        _bounded_text(proposal[key], f"proposal {key}", maximum)
    if len(canonical_json_bytes(proposal)) > MAX_AGENT_RESPONSE_BYTES:
        raise CoordinationError("agent proposal exceeds its byte limit")
    return proposal


def parse_adapter_events(kind: str, raw: bytes) -> tuple[dict[str, Any], int]:
    """Establish the adapter-output invariant before proposal consumption.

    The bounded input must be JSONL in the selected adapter's accepted event
    shape, every candidate proposal must satisfy the closed response schema,
    and exactly one final proposal must be present.
    """
    if len(raw) > MAX_AGENT_OUTPUT_BYTES:
        raise CoordinationError("agent output exceeds the global byte limit")
    proposals: list[dict[str, Any]] = []
    lines = raw.splitlines()
    if len(lines) > MAX_AGENT_EVENTS:
        raise CoordinationError("agent output exceeds the event limit")
    for line in lines:
        if not line.strip():
            continue
        try:
            event = json.loads(line)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise CoordinationError("agent output contains non-JSONL data") from exc
        if not isinstance(event, dict):
            raise CoordinationError("agent event must be an object")
        candidate: Any = None
        if kind == "GENERIC_JSONL" and event.get("type") == "proposal":
            candidate = event.get("proposal")
        elif kind == "CODEX_JSONL" and event.get("type") == "item.completed":
            item = event.get("item")
            if isinstance(item, dict) and item.get("type") == "agent_message":
                candidate = item.get("text")
        elif kind == "CLAUDE_STREAM_JSON" and event.get("type") == "result":
            candidate = event.get("structured_output", event.get("result"))
        if isinstance(candidate, str):
            try:
                candidate = json.loads(candidate)
            except json.JSONDecodeError as exc:
                raise CoordinationError("agent final response is not structured JSON") from exc
        if candidate is not None:
            proposals.append(_validate_agent_proposal(candidate))
    if len(proposals) != 1:
        raise CoordinationError(f"agent stream must contain exactly one final proposal, got {len(proposals)}")
    return proposals[0], len(lines)


def build_agent_prompt(
    *, role: dict[str, Any], campaign: dict[str, Any], visible_records: Sequence[dict[str, Any]]
) -> str:
    public_campaign = {
        "campaign_id": campaign["campaign_id"],
        "upstream": campaign["upstream"],
        "challenge": campaign["challenge"],
        "measurement": {
            "minimum_speedup": campaign["measurement"]["minimum_speedup"],
            "max_relative_mad": campaign["measurement"]["max_relative_mad"],
        },
    }
    if role["role"] == "BLIND_EXPLORER":
        research_context: list[dict[str, Any]] = []
        mandate = (
            "Explore independently without human-seed context supplied by the coordinator. "
            "This role is prompt-blind only; do not claim filesystem isolation."
        )
    else:
        visible_types = (
            {"HUMAN_SEED", "HUMAN_INTERVENTION", "LEAD", "EXPERIMENT", "MEMORY_CAPSULE"}
            if role["role"] == "ADVERSARIAL_FALSIFIER"
            else {"HUMAN_SEED", "HUMAN_INTERVENTION", "MEMORY_CAPSULE"}
        )
        research_context = [
            {
                "record_id": record["record_id"],
                "record_type": record["record_type"],
                "title": record["title"],
                "summary": record["summary"],
                "payload": record["payload"],
            }
            for record in visible_records
            if record["record_type"] in visible_types
        ]
        if role["role"] == "SEEDED_EXPLORER":
            mandate = "Search for an executable optimization suggested by the admitted seed."
        elif role["role"] == "OPEN_EXPLORER":
            mandate = "Explore the frozen optimization question without a supplied human hypothesis."
        else:
            mandate = (
                "Try to falsify the strongest published mechanism or produce an executable "
                "counter-direction."
            )
    payload = {
        "task": "provably.fast owner-operated Stwo discovery",
        "role": role["role"],
        "mandate": mandate,
        "campaign": public_campaign,
        "visible_research_context": research_context,
        "rules": [
            "Edit only the campaign allowed paths.",
            "Do not edit tests, benchmarks, verifier, security parameters, manifests, or evaluator files.",
            "Make one coherent attempt and leave the worktree with the proposed source change.",
            "Do not claim a verified speedup or promotion.",
            "Return only the required structured proposal. Do not include private reasoning.",
        ],
    }
    return json.dumps(payload, sort_keys=True, indent=2)


def _artifact_relative_parts(destination: Path, artifacts_root: Path) -> tuple[str, ...]:
    try:
        relative = destination.relative_to(artifacts_root)
    except ValueError as exc:
        raise InfrastructureError("retained artifact path escaped its artifact root") from exc
    if (
        relative.is_absolute()
        or not relative.parts
        or any(part in {"", ".", ".."} for part in relative.parts)
    ):
        raise InfrastructureError("retained artifact path escaped its artifact root")
    return relative.parts


def _assert_directory_path_identity(
    path: Path, descriptor: int, operation: str
) -> None:
    """Fail if a public directory path no longer names an opened capability."""
    try:
        current = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as exc:
        raise InfrastructureError(
            f"coordinator graph parent changed during {operation}"
        ) from exc
    try:
        expected = os.fstat(descriptor)
        observed = os.fstat(current)
    finally:
        os.close(current)
    if (observed.st_dev, observed.st_ino) != (expected.st_dev, expected.st_ino):
        raise InfrastructureError(
            f"coordinator graph parent changed during {operation}"
        )


def _open_artifact_root(artifacts_root: Path, *, create: bool) -> int:
    nofollow = getattr(os, "O_NOFOLLOW", None)
    directory = getattr(os, "O_DIRECTORY", None)
    if nofollow is None or directory is None or os.open not in os.supports_dir_fd:
        raise InfrastructureError("descriptor-relative artifact retention is unsupported")
    if create:
        artifacts_root.mkdir(parents=True, exist_ok=True)
    metadata = os.lstat(artifacts_root)
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
        raise InfrastructureError("artifact root must be a real directory")
    descriptor = os.open(artifacts_root, os.O_RDONLY | nofollow | directory)
    opened = os.fstat(descriptor)
    if (opened.st_dev, opened.st_ino) != (metadata.st_dev, metadata.st_ino):
        os.close(descriptor)
        raise InfrastructureError("artifact root changed while it was opened")
    return descriptor


def _open_artifact_parent(
    artifacts_root: Path, parent_parts: Sequence[str], *, create: bool
) -> int:
    descriptor = _open_artifact_root(artifacts_root, create=create)
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY
    try:
        for part in parent_parts:
            try:
                child = os.open(part, flags, dir_fd=descriptor)
            except FileNotFoundError:
                if not create:
                    raise
                try:
                    os.mkdir(part, 0o700, dir_fd=descriptor)
                    os.fsync(descriptor)
                except FileExistsError:
                    pass
                child = os.open(part, flags, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
        return descriptor
    except FileNotFoundError:
        os.close(descriptor)
        raise
    except OSError as exc:
        os.close(descriptor)
        raise InfrastructureError(
            "retained artifact directory is not a stable real directory"
        ) from exc


def _retain_adapter_artifact(
    destination: Path, data: bytes, *, artifacts_root: Path, kind: str
) -> dict[str, str]:
    parts = _artifact_relative_parts(destination, artifacts_root)
    parent = _open_artifact_parent(artifacts_root, parts[:-1], create=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    created = False
    try:
        descriptor = os.open(parts[-1], flags, 0o600, dir_fd=parent)
        created = True
        try:
            with os.fdopen(descriptor, "wb", closefd=True) as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.fsync(parent)
        except BaseException:
            if created:
                try:
                    os.unlink(parts[-1], dir_fd=parent)
                except FileNotFoundError:
                    pass
            raise
    except FileExistsError as exc:
        raise InfrastructureError("retained artifact already exists") from exc
    except OSError as exc:
        raise InfrastructureError("retained artifact could not be created safely") from exc
    finally:
        os.close(parent)
    relative = Path(*parts)
    return {
        "kind": kind,
        "path": relative.as_posix(),
        "sha256": sha256_bytes(data),
    }


def _verify_retained_artifact(
    artifact: dict[str, str], *, artifacts_root: Path, maximum_bytes: int
) -> None:
    relative = Path(artifact["path"])
    if relative.is_absolute():
        raise InfrastructureError("retained artifact path escaped its artifact root")
    parts = _artifact_relative_parts(artifacts_root / relative, artifacts_root)
    parent = _open_artifact_parent(artifacts_root, parts[:-1], create=False)
    try:
        descriptor = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW, dir_fd=parent)
    except FileNotFoundError:
        os.close(parent)
        raise
    except OSError as exc:
        os.close(parent)
        raise InfrastructureError("retained artifact could not be opened safely") from exc
    digest = hashlib.sha256()
    size = 0
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            raise InfrastructureError("retained artifact is not a regular file")
        while chunk := os.read(descriptor, 1024 * 1024):
            size += len(chunk)
            if size > maximum_bytes:
                raise InfrastructureError("retained artifact exceeds its byte bound")
            digest.update(chunk)
    finally:
        os.close(descriptor)
        os.close(parent)
    if digest.hexdigest() != artifact["sha256"]:
        raise InfrastructureError("retained artifact digest mismatch")


def _verify_adapter_run_artifacts(
    adapter_runs: Sequence[dict[str, Any]], *, artifacts_root: Path
) -> None:
    """Enforce the adapter-artifact publication invariant.

    Successful return means every run is an object with one canonical output
    digest; exactly one closed prompt, stdout, and stderr descriptor; canonical
    artifact digests; retained bytes matching those digests; and a stdout
    descriptor digest equal to the run's output digest.
    """
    maximum_by_kind = {
        "agent-prompt": MAX_AGENT_PROMPT_BYTES,
        "agent-stdout": MAX_AGENT_OUTPUT_BYTES,
        "agent-stderr": MAX_AGENT_OUTPUT_BYTES,
    }
    expected_kinds = set(maximum_by_kind)
    for run in adapter_runs:
        if not isinstance(run, dict):
            raise InfrastructureError("adapter run evidence must be an object")
        output_digest = run.get("output_digest")
        if not isinstance(output_digest, str) or re.fullmatch(
            r"[0-9a-f]{64}", output_digest
        ) is None:
            raise InfrastructureError("adapter run output_digest must be canonical SHA-256")
        artifacts = run.get("artifacts")
        if not isinstance(artifacts, (list, tuple)):
            raise InfrastructureError("adapter run artifacts must be a sequence")
        by_kind: dict[str, dict[str, str]] = {}
        for artifact in artifacts:
            if not isinstance(artifact, dict) or set(artifact) != {"kind", "path", "sha256"}:
                raise InfrastructureError(
                    "adapter artifact metadata must be a closed kind/path/sha256 object"
                )
            if not all(isinstance(artifact[field], str) for field in artifact):
                raise InfrastructureError("adapter artifact metadata fields must be strings")
            kind = artifact["kind"]
            if kind not in expected_kinds or kind in by_kind:
                raise InfrastructureError(
                    "adapter run must retain exactly one prompt, stdout, and stderr artifact"
                )
            if re.fullmatch(r"[0-9a-f]{64}", artifact["sha256"]) is None:
                raise InfrastructureError("adapter artifact sha256 must be canonical")
            by_kind[kind] = artifact
        kinds = list(by_kind)
        if len(artifacts) != len(expected_kinds) or set(kinds) != expected_kinds:
            raise InfrastructureError(
                "adapter run must retain exactly one prompt, stdout, and stderr artifact"
            )
        if by_kind["agent-stdout"]["sha256"] != output_digest:
            raise InfrastructureError(
                "adapter output_digest does not match retained stdout artifact"
            )
        for kind, artifact in by_kind.items():
            _verify_retained_artifact(
                artifact,
                artifacts_root=artifacts_root,
                maximum_bytes=maximum_by_kind[kind],
            )


def _verify_adapter_run_supervision(
    adapter_runs: Sequence[dict[str, Any]], *, profile: dict[str, Any]
) -> None:
    for run in adapter_runs:
        try:
            status = SupervisorStatus(run["process_status"])
        except (KeyError, TypeError, ValueError) as exc:
            raise InfrastructureError("adapter run has an invalid supervisor status") from exc
        _validate_supervisor_evidence(
            run.get("supervisor"), profile=profile, status=status
        )


def _verify_adapter_run_identity(adapter_runs: Sequence[dict[str, Any]]) -> None:
    """Every retained run is natively bound to its coordination run and work.

    ``run_id``/``work_id`` are required safe identifiers; ``attempt_id`` and
    ``patch_digest`` are required once the role produced them and may be null
    only while the role failed before creating either. Verification-side
    code must never synthesize any of the four.
    """
    for run in adapter_runs:
        for key in ("run_id", "work_id"):
            try:
                _safe_id(run.get(key), f"adapter run {key}")
            except CoordinationError as exc:
                raise InfrastructureError(
                    f"adapter run {key} must be a non-empty native identifier"
                ) from exc
        for key in ("attempt_id", "patch_digest"):
            value = run.get(key)
            if value is not None and (
                not isinstance(value, str) or not value or len(value) > 128
            ):
                raise InfrastructureError(
                    f"adapter run {key} must be a bounded identifier or null"
                )
        model_tokens = run.get("model_tokens")
        if model_tokens is not None and (
            type(model_tokens) is not int or not 0 <= model_tokens <= 1_000_000_000
        ):
            raise InfrastructureError(
                "adapter run model_tokens must be a bounded integer or null"
            )


def _role_outcome_json(outcome: RoleOutcome) -> dict[str, Any]:
    value = dataclasses.asdict(outcome)
    value["coordination_state"] = outcome.coordination_state.value
    value["evaluator_status"] = (
        None if outcome.evaluator_status is None else outcome.evaluator_status.value
    )
    return value


def _adapter_run_json(run: AdapterRunEvidence) -> dict[str, Any]:
    value = dataclasses.asdict(run)
    value["process_status"] = run.process_status.value
    return value


def _shebang_interpreter_chain(executable_path: Path) -> list[dict[str, Any]]:
    chain: list[dict[str, Any]] = []
    current = executable_path
    seen: set[str] = set()
    for _ in range(5):
        with current.open("rb") as handle:
            first_line = handle.readline(4097)
        if not first_line.startswith(b"#!"):
            return chain
        if len(first_line) > 4096:
            raise InfrastructureError("adapter shebang exceeds its byte bound")
        try:
            shebang = first_line[2:].strip().decode("ascii")
        except UnicodeDecodeError as exc:
            raise InfrastructureError("adapter shebang must be ASCII") from exc
        interpreter_text, separator, argument = shebang.partition(" ")
        argument = argument.strip() if separator else ""
        if (
            not interpreter_text
            or any(character.isspace() for character in interpreter_text)
            or len(argument) > 256
            or any(ord(character) < 32 or ord(character) == 127 for character in argument)
        ):
            raise InfrastructureError(
                "adapter shebang must name one bounded interpreter and optional argument"
            )
        interpreter = Path(interpreter_text)
        if not interpreter.is_absolute() or not interpreter.is_file():
            raise InfrastructureError(
                "adapter shebang must name one available absolute interpreter"
            )
        key = str(interpreter)
        if key in seen:
            raise InfrastructureError("adapter shebang chain contains a cycle")
        seen.add(key)
        resolved_interpreter = interpreter.resolve(strict=True)
        chain.append(
            {
                "kind": "SHEBANG_INTERPRETER",
                "name": interpreter.name,
                "path": str(interpreter),
                "resolved_path": str(resolved_interpreter),
                "sha256": sha256_file(interpreter),
                "arguments": [argument] if argument else [],
            }
        )
        canonical_env = Path("/usr/bin/env").resolve(strict=True)
        if resolved_interpreter == canonical_env:
            if (
                not argument
                or any(character.isspace() for character in argument)
                or "/" in argument
                or argument.startswith("-")
            ):
                raise InfrastructureError(
                    "env shebang must select one direct interpreter without options"
                )
            selected_text = shutil.which(argument, path=FIXED_ENVIRONMENT["PATH"])
            if selected_text is None:
                raise InfrastructureError(
                    f"env-selected interpreter is unavailable under supervised PATH: {argument}"
                )
            selected = Path(selected_text).absolute()
            if not selected.is_file():
                raise InfrastructureError(
                    f"env-selected interpreter is not a regular file: {selected}"
                )
            selected_key = str(selected)
            if selected_key in seen:
                raise InfrastructureError("adapter shebang chain contains a cycle")
            seen.add(selected_key)
            chain.append(
                {
                    "kind": "ENV_SELECTED_INTERPRETER",
                    "name": selected.name,
                    "path": str(selected),
                    "resolved_path": str(selected.resolve(strict=True)),
                    "sha256": sha256_file(selected),
                    "arguments": [],
                }
            )
            current = selected
            continue
        current = interpreter
    raise InfrastructureError("adapter shebang chain exceeds its depth bound")


def adapter_execution_identity(
    argv: Sequence[str], *, adapter_kind: str, worktree: Path
) -> dict[str, Any]:
    executable_path = Path(argv[0])
    identity: dict[str, Any] = {
        "name": executable_path.name,
        "sha256": sha256_file(executable_path),
        "implementation_files": [],
    }
    if adapter_kind == "GENERIC_JSONL" and len(argv) != 1:
        raise InfrastructureError(
            "generic adapter execution escaped its single-executable plan"
        )
    identity["implementation_files"] = _shebang_interpreter_chain(executable_path)
    return identity


def _adapter_execution_identity(
    argv: Sequence[str], *, adapter_kind: str, worktree: Path
) -> dict[str, Any]:
    """Compatibility wrapper for existing internal callers and tests."""
    return adapter_execution_identity(argv, adapter_kind=adapter_kind, worktree=worktree)


def _validate_supervisor_evidence(
    evidence: Any,
    *,
    profile: dict[str, Any],
    status: SupervisorStatus,
) -> dict[str, Any]:
    required = {
        "schema_version",
        "profile_id",
        "profile_digest",
        "kind",
        "truth_label",
        "network_policy",
        "teardown_policy",
        "environment_names",
        "supported",
        "cleanup_verified",
        "tools",
        "workspace",
        "cgroup",
        "terminal",
        "accounting_started",
        "diagnostic",
    }
    if not isinstance(evidence, dict) or set(evidence) != required:
        raise InfrastructureError("supervisor evidence is not a closed object")
    if evidence["schema_version"] != SUPERVISOR_SCHEMA_VERSION:
        raise InfrastructureError("supervisor evidence uses an unsupported schema")
    for key in ("supported", "cleanup_verified", "accounting_started"):
        if type(evidence[key]) is not bool:
            raise InfrastructureError(f"supervisor evidence {key} must be boolean")
    diagnostic = evidence["diagnostic"]
    if diagnostic is not None and (
        not isinstance(diagnostic, str) or not diagnostic or len(diagnostic) > 500
    ):
        raise InfrastructureError("supervisor evidence diagnostic is invalid")
    if evidence["profile_id"] != profile["profile_id"]:
        raise InfrastructureError("supervisor evidence uses another profile")
    if evidence["profile_digest"] != supervisor_profile_digest(profile):
        raise InfrastructureError("supervisor evidence uses another profile digest")
    for key in ("kind", "truth_label", "network_policy", "teardown_policy"):
        if evidence[key] != profile[key]:
            raise InfrastructureError(f"supervisor evidence changed {key}")
    expected_environment = sorted(
        set(FIXED_ENVIRONMENT) | set(profile["environment_allowlist"])
    )
    if evidence["environment_names"] != expected_environment:
        raise InfrastructureError("supervisor evidence changed the environment boundary")
    if status == SupervisorStatus.UNSUPPORTED:
        if evidence["supported"] or evidence["accounting_started"]:
            raise InfrastructureError("unsupported supervisor evidence is contradictory")
        if evidence["cleanup_verified"]:
            raise InfrastructureError("unsupported supervisor evidence claims cleanup")
        return evidence
    if not evidence["supported"]:
        raise InfrastructureError("supervisor executed under an unsupported boundary")
    if evidence["tools"] != profile["launcher_identity"]:
        raise InfrastructureError("supervisor launcher identity changed")
    if not evidence["cleanup_verified"]:
        raise InfrastructureError("supervisor cleanup was not verified")
    if status == SupervisorStatus.COMPLETED:
        if not evidence["accounting_started"]:
            raise InfrastructureError("completed supervisor run has no cgroup accounting")
        if not isinstance(evidence["workspace"], dict):
            raise InfrastructureError("completed supervisor run has no workspace facts")
        if not isinstance(evidence["cgroup"], dict):
            raise InfrastructureError("completed supervisor run has no cgroup facts")
        if not isinstance(evidence["terminal"], dict):
            raise InfrastructureError("completed supervisor run has no terminal facts")
    return evidence


# Invariant: the selected executable, every interpreter implementation, their
# digests, and the complete runtime closure match preregistration around dispatch.
def _verify_preregistered_adapter_identity(
    expected: Any,
    *,
    argv: Sequence[str],
    observed: dict[str, Any],
    requested_command: str | None = None,
) -> None:
    required = {
        "identity_type", "requested", "resolved_path", "name", "sha256",
        "implementation_files", "dependency_closure",
    }
    if not isinstance(expected, dict) or set(expected) != required:
        raise InfrastructureError("preregistered adapter identity is not a closed object")
    if expected["identity_type"] != "EXECUTABLE_FILE_SET_SHA256":
        raise InfrastructureError("preregistered adapter identity is not executable-backed")
    try:
        resolved = str(Path(argv[0]).resolve(strict=True))
    except OSError as exc:
        raise InfrastructureError("preregistered adapter executable is unavailable") from exc
    requested = argv[0] if requested_command is None else requested_command
    if (
        expected["requested"] != requested
        or expected["resolved_path"] != resolved
        or expected["name"] != observed.get("name")
        or expected["sha256"] != observed.get("sha256")
        or expected["implementation_files"] != observed.get("implementation_files")
    ):
        raise InfrastructureError("adapter execution identity differs from preregistration")
    try:
        closure = verify_adapter_dependency_closure(expected["dependency_closure"])
        contained = closure_contains_executable(
            closure, Path(resolved), expected["sha256"]
        )
    except AdapterClosureError as exc:
        raise InfrastructureError(str(exc)) from exc
    if not contained:
        raise InfrastructureError("adapter dependency closure omits the executed binary")
    for item in expected["implementation_files"]:
        if not closure_contains_executable(
            closure, Path(item["resolved_path"]), item["sha256"]
        ):
            raise InfrastructureError(
                "adapter dependency closure omits an interpreter implementation"
            )


def run_adapter(
    *, role: dict[str, Any], campaign: dict[str, Any], visible_records: Sequence[dict[str, Any]],
    worktree: Path, lab_root: Path, timeout_seconds: int, max_output_bytes: int,
    artifact_dir: Path, artifacts_root: Path, workspace_root: Path,
    supervisor_profile: dict[str, Any],
    additional_inaccessible_paths: Sequence[Path] = (),
    supervisor_runner: Callable[..., SupervisorProcessResult] = run_systemd_supervised,
    expected_execution_identity: dict[str, Any] | None = None,
) -> AdapterResult:
    prompt = build_agent_prompt(role=role, campaign=campaign, visible_records=visible_records)
    prompt_bytes = prompt.encode("utf-8")
    if len(prompt_bytes) > MAX_AGENT_PROMPT_BYTES:
        raise InfrastructureError("agent prompt exceeds its coordinator byte limit")
    argv = adapter_command(role["adapter"], model=role["model"], worktree=worktree, lab_root=lab_root)
    executable = _adapter_execution_identity(
        argv, adapter_kind=role["adapter"]["kind"], worktree=worktree
    )
    if expected_execution_identity is not None:
        _verify_preregistered_adapter_identity(
            expected_execution_identity,
            argv=argv,
            observed=executable,
            requested_command=role["adapter"]["command"][0],
        )
    process_result = supervisor_runner(
        argv,
        cwd=worktree,
        workspace_root=workspace_root,
        prompt=prompt,
        unit_name=f"pvfast-agent-{uuid.uuid4().hex}",
        wall_seconds=timeout_seconds,
        max_output_bytes=max_output_bytes,
        profile=supervisor_profile,
        inaccessible_paths=(
            lab_root,
            artifacts_root,
            *additional_inaccessible_paths,
        ),
    )
    artifacts = (
        _retain_adapter_artifact(
            artifact_dir / "prompt.json", prompt_bytes, artifacts_root=artifacts_root, kind="agent-prompt"
        ),
        _retain_adapter_artifact(
            artifact_dir / "stdout.jsonl", process_result.stdout, artifacts_root=artifacts_root, kind="agent-stdout"
        ),
        _retain_adapter_artifact(
            artifact_dir / "stderr.log", process_result.stderr, artifacts_root=artifacts_root, kind="agent-stderr"
        ),
    )
    evidence = AdapterResult(
        proposal=None,
        executable=executable,
        output_digest=sha256_bytes(process_result.stdout),
        event_count=0,
        duration_seconds=process_result.duration_seconds,
        completed_at=_now(),
        artifacts=artifacts,
        executed_argv=tuple(argv),
        process_status=process_result.status,
        returncode=process_result.returncode,
        supervisor=process_result.evidence,
    )
    try:
        _validate_supervisor_evidence(
            process_result.evidence,
            profile=supervisor_profile,
            status=process_result.status,
        )
    except InfrastructureError as exc:
        raise AdapterEvidenceError(str(exc), evidence, fatal=True) from exc
    try:
        final_identity = _adapter_execution_identity(
            argv, adapter_kind=role["adapter"]["kind"], worktree=worktree
        )
    except (InfrastructureError, OSError) as exc:
        raise AdapterEvidenceError(
            "adapter implementation became unavailable during execution",
            evidence,
            fatal=True,
        ) from exc
    if executable != final_identity:
        raise AdapterEvidenceError("adapter implementation changed during execution", evidence)
    if expected_execution_identity is not None:
        try:
            _verify_preregistered_adapter_identity(
                expected_execution_identity,
                argv=argv,
                observed=final_identity,
                requested_command=role["adapter"]["command"][0],
            )
        except InfrastructureError as exc:
            raise AdapterEvidenceError(str(exc), evidence, fatal=True) from exc
    process_failures = {
        SupervisorStatus.STDOUT_LIMIT: "agent stdout exceeded its campaign bound",
        SupervisorStatus.STDERR_LIMIT: "agent stderr exceeded its campaign bound",
        SupervisorStatus.TIMED_OUT: "agent exceeded its wall-time budget",
        SupervisorStatus.CPU_LIMIT: "agent exceeded its aggregate CPU budget",
        SupervisorStatus.MEMORY_LIMIT: "agent exceeded its memory or swap budget",
        SupervisorStatus.PID_LIMIT: "agent exceeded its process-tree PID budget",
        SupervisorStatus.WORKSPACE_LIMIT: "agent exceeded its writable workspace budget",
        SupervisorStatus.PROMPT_DELIVERY_FAILED: "agent adapter closed before receiving its prompt",
        SupervisorStatus.ACCOUNTING_FAILED: "agent supervisor accounting was uncertain",
        SupervisorStatus.CLEANUP_FAILED: "agent supervisor cleanup was uncertain",
        SupervisorStatus.UNSUPPORTED: "agent supervisor profile is unsupported on this host",
        SupervisorStatus.NONZERO_EXIT: f"agent adapter exited with status {process_result.returncode}",
    }
    failure = process_failures.get(process_result.status)
    if failure is not None:
        raise AdapterEvidenceError(
            failure,
            evidence,
            fatal=process_result.status
            in {
                SupervisorStatus.ACCOUNTING_FAILED,
                SupervisorStatus.CLEANUP_FAILED,
                SupervisorStatus.UNSUPPORTED,
            },
        )
    try:
        proposal, event_count = parse_adapter_events(
            role["adapter"]["kind"], process_result.stdout
        )
    except CoordinationError as exc:
        raise AdapterEvidenceError(str(exc), evidence) from exc
    return dataclasses.replace(evidence, proposal=proposal, event_count=event_count)


def _write_patch(
    worktree: Path, commit: str, destination: Path, *, artifacts_root: Path
) -> str:
    completed = git(worktree, "diff", "--binary", "--full-index", commit, "--", check=False)
    if completed.returncode != 0:
        raise InfrastructureError("cannot derive the agent patch")
    patch = completed.stdout.encode("utf-8")
    if not patch:
        raise CoordinationError("agent completed without a source change")
    if len(patch) > MAX_PATCH_BYTES:
        raise CoordinationError("agent patch exceeds its coordinator byte limit")
    artifact = _retain_adapter_artifact(
        destination,
        patch,
        artifacts_root=artifacts_root,
        kind="candidate-patch",
    )
    return artifact["sha256"]


def _hide_worktree_git_pointer(worktree: Path) -> bytes:
    pointer = worktree / ".git"
    metadata = pointer.lstat()
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > 4096:
        raise InfrastructureError("worktree git pointer is not a bounded regular file")
    value = pointer.read_bytes()
    if not value.startswith(b"gitdir: ") or b"\0" in value:
        raise InfrastructureError("worktree git pointer is malformed")
    pointer.unlink()
    directory = os.open(worktree, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
    return value


def _restore_worktree_git_pointer(worktree: Path, value: bytes) -> None:
    pointer = worktree / ".git"
    descriptor = os.open(
        pointer,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
        0o600,
    )
    try:
        with os.fdopen(descriptor, "wb", closefd=True) as handle:
            handle.write(value)
            handle.flush()
            os.fsync(handle.fileno())
        directory = os.open(worktree, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    except BaseException:
        pointer.unlink(missing_ok=True)
        raise


def _edge(edge_type: str, record_id: str) -> dict[str, str]:
    return {"edge_type": edge_type, "record_id": record_id}


def _append(
    graph_path: Path, records: list[dict[str, Any]], record: dict[str, Any],
    campaign: dict[str, Any], results: list[dict[str, Any]],
    *, graph_directory_fd: int | None = None,
) -> dict[str, Any]:
    if graph_directory_fd is None:
        admitted = append_research_record(graph_path, record, campaign, results)
    else:
        admitted = append_research_record_at(
            graph_directory_fd,
            graph_path.name,
            graph_path,
            record,
            campaign,
            results,
        )
    records.append(admitted)
    return admitted


def _now() -> str:
    import datetime as dt

    return dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z")


def admit_human_seed(
    *, campaign_path: Path, results_path: Path, artifacts_root: Path,
    graph_path: Path, seed_path: Path, operator_id: str,
) -> dict[str, str]:
    """Seed-admission invariant: persist only a bounded, campaign-bound seed.

    Admission requires an empty canonical graph, an exact closed seed shape,
    a safe operator identity, bounded text and lists, safe references, and a
    target module accepted by the frozen campaign edit policy.
    """
    campaign = validate_campaign(load_json(campaign_path))
    results = load_results(results_path)
    validate_results_for_campaign(campaign, results, artifacts_root)
    original = read_research_graph_snapshot(graph_path)
    if original is not None:
        records = load_research_graph(graph_path, campaign, results)
    else:
        records = []
    if records:
        raise CoordinationError("seed admission requires an empty research graph")
    _safe_id(operator_id, "operator_id")
    seed_input = _require_keys(
        load_json(seed_path),
        {
            "title",
            "summary",
            "hypothesis",
            "target_module",
            "mechanism",
            "invariants",
            "proposed_falsification",
            "references",
            "attribution",
            "admission_reason",
        },
        "human seed",
    )
    for key, maximum in (
        ("title", 160),
        ("summary", 1200),
        ("hypothesis", 1200),
        ("target_module", 240),
        ("mechanism", 1200),
        ("proposed_falsification", 1200),
        ("attribution", 240),
        ("admission_reason", 800),
    ):
        _bounded_text(seed_input[key], f"human seed {key}", maximum)
    for key, maximum_items, maximum_text in (
        ("invariants", 32, 400),
        ("references", 32, 500),
    ):
        value = seed_input[key]
        if not isinstance(value, list) or not value or len(value) > maximum_items:
            raise CoordinationError(f"human seed {key} must be a bounded non-empty list")
        for item in value:
            _bounded_text(item, f"human seed {key} item", maximum_text)
    if any(not item.startswith(("https://", "http://", "urn:")) for item in seed_input["references"]):
        raise CoordinationError("human seed references must be HTTP(S) URLs or URNs")
    accepted, rejected = classify_paths([seed_input["target_module"]], campaign)
    if rejected or accepted != [seed_input["target_module"]]:
        raise CoordinationError("human seed target_module is outside the frozen edit surface")

    author = {"actor_id": operator_id, "role": "HUMAN", "model": None}
    seed = _make_record(
        campaign=campaign,
        records=records,
        record_type="HUMAN_SEED",
        title=seed_input["title"],
        summary=seed_input["summary"],
        author=author,
        visibility="ISLAND",
        island_id="human-seed",
        parents=[],
        evidence_refs=[],
        payload={
            "hypothesis": seed_input["hypothesis"],
            "target_commit": campaign["upstream"]["commit"],
            "target_module": seed_input["target_module"],
            "mechanism": seed_input["mechanism"],
            "invariants": seed_input["invariants"],
            "proposed_falsification": seed_input["proposed_falsification"],
            "references": seed_input["references"],
            "attribution": seed_input["attribution"],
        },
    )
    graph_path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, staged_name = tempfile.mkstemp(
        prefix=f".{graph_path.name}.admission-", suffix=".tmp", dir=graph_path.parent
    )
    staged_graph = Path(staged_name)
    try:
        with os.fdopen(descriptor, "wb", closefd=True) as handle:
            handle.write(original or b"")
            handle.flush()
            os.fsync(handle.fileno())
        seed = _append(staged_graph, records, seed, campaign, results)
        intervention = _make_record(
            campaign=campaign,
            records=records,
            record_type="HUMAN_INTERVENTION",
            title="Human seed admitted",
            summary="The operator admitted a bounded, non-executable research direction.",
            author=author,
            visibility="ISLAND",
            island_id="human-seed",
            parents=[_edge("DERIVED_FROM", seed["record_id"])],
            evidence_refs=[],
            payload={"action": "ADMIT", "reason": seed_input["admission_reason"], "redaction_note": None},
        )
        intervention = _append(staged_graph, records, intervention, campaign, results)
        candidate = read_research_graph_snapshot(staged_graph)
        if candidate is None:
            raise InfrastructureError("staged seed graph disappeared")
        commit_research_graph_snapshot(
            graph_path,
            expected=original,
            candidate=candidate,
            campaign=campaign,
            results=results,
        )
        return {
            "seed_record_id": seed["record_id"],
            "intervention_record_id": intervention["record_id"],
        }
    finally:
        staged_graph.unlink(missing_ok=True)
        staged_graph.with_name(f".{staged_graph.name}.lock").unlink(missing_ok=True)


def _make_record(
    *, campaign: dict[str, Any], records: Sequence[dict[str, Any]], record_type: str,
    title: str, summary: str, author: dict[str, Any], visibility: str,
    island_id: str | None, parents: list[dict[str, str]], evidence_refs: list[dict[str, str]],
    payload: dict[str, Any],
) -> dict[str, Any]:
    return make_research_record(
        campaign=campaign,
        sequence=len(records),
        created_at=_now(),
        record_type=record_type,
        title=title,
        summary=summary,
        author=author,
        visibility=visibility,
        island_id=island_id,
        parents=parents,
        evidence_refs=evidence_refs,
        payload=payload,
    )


def _attempt_record(results: Sequence[dict[str, Any]], attempt_id: str) -> dict[str, Any]:
    matches = [result for result in results if result["attempt_id"] == attempt_id]
    if len(matches) != 1:
        raise CoordinationError("evaluator did not retain exactly one coordinator attempt")
    return matches[0]


def _select_reproduction_candidates(
    candidates: Sequence[dict[str, Any]],
    results: Sequence[dict[str, Any]],
    campaign: dict[str, Any],
    limit: int,
) -> list[dict[str, Any]]:
    scored = []
    for record in candidates:
        speedup = _attempt_record(results, record["payload"]["attempt_id"])["measurement"]["speedup"]
        try:
            valid_speedup = type(speedup) in {int, float} and math.isfinite(speedup) and speedup > 0
        except OverflowError:
            valid_speedup = False
        if not valid_speedup:
            raise InfrastructureError("candidate ranking has no valid speedup")
        scored.append((speedup, record["record_id"], record))
    scored.sort(key=lambda item: (item[0], item[1]), reverse=True)
    if not scored:
        return []
    strongest = scored[0][0]
    tolerance = 2 * campaign["measurement"]["max_relative_mad"]
    return [
        record
        for speedup, _, record in scored[:limit]
        if (strongest - speedup) / strongest <= tolerance
    ]


def _require_retained_patch(retained: dict[str, Any], expected_digest: str) -> None:
    if retained["patch_digest"] != expected_digest:
        raise InfrastructureError("evaluator retained a different patch digest")


def _bounded_failure_reason(error: Exception) -> str:
    redacted = str(redact_host_local_paths(str(error))).strip()
    return (redacted or "agent failed without a diagnostic")[:1000]


def _reproduction_failure_summary(
    failures: Sequence[tuple[str, str]], slot_count: int
) -> str | None:
    if not failures:
        return None
    if slot_count == 1:
        return failures[0][1][:MAX_REPRODUCTION_FAILURE_CHARS]
    per_entry = (MAX_REPRODUCTION_FAILURE_CHARS - 2 * (slot_count - 1)) // slot_count
    entries = []
    for record_id, reason in failures:
        prefix = f"{record_id}: "
        remaining = per_entry - len(prefix)
        marker = " [truncated]"
        if len(reason) > remaining:
            reason = reason[: remaining - len(marker)] + marker
        entries.append(prefix + reason)
    return "; ".join(entries)


def _require_unchanged_coordinator_identity(
    lab_root: Path, expected_identity: dict[str, Any]
) -> None:
    current_identity = source_file_set_identity(lab_root, COORDINATOR_IDENTITY_FILES)
    if current_identity != expected_identity:
        raise InfrastructureError("coordinator source identity changed during the run")


def _run_coordinator_staged(
    *, campaign_path: Path, plan_path: Path, source: Path, results_path: Path,
    artifacts_root: Path, graph_path: Path, workspace_root: Path, lab_root: Path,
    run_id: str, work_id: str,
    evaluator: Callable[..., dict[str, Any]],
    adapter_runner: Callable[..., AdapterResult] = run_adapter,
    path_guard: Callable[[str], None] | None = None,
    graph_directory_fd: int | None = None,
) -> dict[str, Any]:
    def guard(operation: str) -> None:
        if path_guard is not None:
            path_guard(operation)

    _journal_run_id(run_id)
    _safe_id(work_id, "work_id")
    guard("coordinator input loading")
    campaign = validate_campaign(load_json(campaign_path))
    plan = validate_coordination_plan(load_json(plan_path), campaign)
    coordinator_identity = source_file_set_identity(lab_root, COORDINATOR_IDENTITY_FILES)
    verify_source(source, campaign["upstream"]["commit"], campaign["upstream"]["repository"])
    results = load_results(results_path)
    validate_results_for_campaign(campaign, results, artifacts_root)
    if graph_directory_fd is None:
        records = load_research_graph(graph_path, campaign, results)
    else:
        graph_snapshot = read_research_graph_snapshot_at(
            graph_directory_fd, graph_path.name, graph_path
        )
        if graph_snapshot is None:
            raise CoordinationError("coordination graph does not exist")
        records = validate_research_graph_snapshot(
            graph_snapshot, graph_path, campaign, results
        )
    seed: dict[str, Any] | None = None
    intervention: dict[str, Any] | None = None
    if plan["research_mode"] == "HUMAN_SEEDED":
        by_id = {record["record_id"]: record for record in records}
        seed = by_id.get(plan["seed_record_id"])
        if seed is None or seed["record_type"] != "HUMAN_SEED":
            raise CoordinationError("coordination plan seed is not an admitted graph seed")
        interventions = [
            record
            for record in records
            if record["record_type"] == "HUMAN_INTERVENTION"
            and any(edge["record_id"] == seed["record_id"] for edge in record["parents"])
            and record["payload"]["action"] == "ADMIT"
        ]
        if len(interventions) != 1:
            raise CoordinationError(
                "coordination seed requires exactly one retained ADMIT intervention"
            )
        intervention = interventions[0]
    elif records:
        raise CoordinationError("open-ended launch requires an empty research graph")
    if any(record["record_type"] == "FINALIST_HANDOFF" for record in records):
        raise CoordinationError("coordination graph is already terminal")
    if any(record["record_type"] in {"LEAD", "EXPERIMENT", "REPRODUCTION"} for record in records):
        raise CoordinationError("launch coordinator requires a graph with no prior research attempts")

    guard("coordinator workspace creation")
    workspace_root.mkdir(parents=True, exist_ok=True)
    if workspace_root.is_symlink():
        raise CoordinationError("coordinator workspace root must not be a symlink")
    outcomes: list[RoleOutcome] = []
    adapter_runs: list[AdapterRunEvidence] = []
    experiment_records: list[dict[str, Any]] = []
    lead_records: list[dict[str, Any]] = []
    patch_by_experiment: dict[str, Path] = {}
    budget = plan["budget"]
    supervisor_profile = plan["supervisor"]
    for ordinal, role in enumerate(plan["roles"], start=1):
        lead_id: str | None = None
        attempt_id: str | None = None
        patch_digest: str | None = None
        adapter_result: AdapterResult | None = None
        role_workspace: Path | None = None
        hidden_git_pointer: bytes | None = None
        fatal_supervisor_error: str | None = None
        try:
            guard("role workspace creation")
            role_workspace = Path(
                tempfile.mkdtemp(
                    prefix=f"{ordinal}-{role['role'].lower()}-", dir=workspace_root
                )
            )
            role_workspace.rmdir()
            guard("role worktree creation")
            git(
                source,
                "worktree",
                "add",
                "--detach",
                str(role_workspace),
                campaign["upstream"]["commit"],
            )
            visible = visible_research_records(
                records, actor_id=role["actor_id"], island_id=role["island_id"]
            )
            if role["role"] != "BLIND_EXPLORER" and seed is not None and intervention is not None:
                shared_seed = [seed, intervention]
                visible_ids = {record["record_id"] for record in visible}
                visible.extend(record for record in shared_seed if record["record_id"] not in visible_ids)
            guard("role worktree preparation")
            hidden_git_pointer = _hide_worktree_git_pointer(role_workspace)
            try:
                try:
                    guard("role adapter execution")
                    adapter_result = adapter_runner(
                        role=role,
                        campaign=campaign,
                        visible_records=visible,
                        worktree=role_workspace,
                        lab_root=lab_root,
                        timeout_seconds=budget["wall_seconds_per_role"],
                        max_output_bytes=budget["max_output_bytes"],
                        artifact_dir=artifacts_root / "coordinator" / run_id / role["actor_id"],
                        artifacts_root=artifacts_root,
                        workspace_root=workspace_root,
                        supervisor_profile=supervisor_profile,
                        additional_inaccessible_paths=(source,),
                    )
                except AdapterEvidenceError as exc:
                    adapter_result = exc.evidence
                    if exc.fatal:
                        fatal_supervisor_error = str(exc)
                    raise
            finally:
                if hidden_git_pointer is not None:
                    guard("role worktree restoration")
                    _restore_worktree_git_pointer(role_workspace, hidden_git_pointer)
                    hidden_git_pointer = None
            proposal = adapter_result.proposal
            if adapter_result.supervisor is None:
                raise InfrastructureError("agent adapter omitted supervisor evidence")
            _validate_supervisor_evidence(
                adapter_result.supervisor,
                profile=supervisor_profile,
                status=adapter_result.process_status,
            )
            if proposal is None:
                raise InfrastructureError("agent adapter returned no parsed proposal")
            if role["role"] == "SEEDED_EXPLORER":
                parent = intervention
            elif role["role"] == "ADVERSARIAL_FALSIFIER":
                parent = lead_records[-1] if lead_records else intervention
            else:
                parent = None
            lead = _make_record(
                campaign=campaign,
                records=records,
                record_type="LEAD",
                title=proposal["title"],
                summary=proposal["summary"],
                author={"actor_id": role["actor_id"], "role": role["role"], "model": role["model"]},
                visibility="CAMPAIGN",
                island_id=None,
                parents=[] if parent is None else [_edge("DERIVED_FROM", parent["record_id"])],
                evidence_refs=[],
                payload={
                    "hypothesis": proposal["hypothesis"],
                    "mechanism": proposal["mechanism"],
                    "expected_effect": proposal["expected_effect"],
                    "test_plan": proposal["test_plan"],
                    "publication_reason": "Published through the one-slot launch coordinator.",
                },
            )
            patch_path = artifacts_root / "coordinator" / f"{lead['record_id']}.patch"
            guard("candidate patch retention")
            patch_digest = _write_patch(
                role_workspace,
                campaign["upstream"]["commit"],
                patch_path,
                artifacts_root=artifacts_root,
            )
            guard("lead retention")
            lead = _append(
                graph_path,
                records,
                lead,
                campaign,
                results,
                graph_directory_fd=graph_directory_fd,
            )
            lead_id = lead["record_id"]
            lead_records.append(lead)
            candidate_id = f"graph-{ordinal}-{role['actor_id']}"
            guard("candidate evaluation")
            result = evaluator(
                campaign_path=campaign_path,
                source=source,
                patch_path=patch_path,
                candidate_id=candidate_id,
                agent_id=role["actor_id"],
                agent_model=role["model"],
                results_path=results_path,
                artifacts_root=artifacts_root,
                lab_root=lab_root,
            )
            guard("candidate result loading")
            results = load_results(results_path)
            validate_results_for_campaign(campaign, results, artifacts_root)
            retained = _attempt_record(results, result["attempt_id"])
            attempt_id = retained["attempt_id"]
            _require_retained_patch(retained, patch_digest)
            status = retained["status"]
            claim_edge = (
                "SUPPORTS"
                if status == "RESEARCH_CANDIDATE"
                else "REFUTES" if status == "VALID_NOT_FASTER" else None
            )
            parents = [_edge("TESTS", lead["record_id"])]
            if claim_edge is not None:
                parents.append(_edge(claim_edge, lead["record_id"]))
            experiment = _make_record(
                campaign=campaign,
                records=records,
                record_type="EXPERIMENT",
                title=f"Evaluation: {proposal['title']}",
                summary=f"Evaluator returned {status.replace('_', ' ').lower()}.",
                author={"actor_id": role["actor_id"], "role": role["role"], "model": role["model"]},
                visibility="CAMPAIGN",
                island_id=None,
                parents=parents,
                evidence_refs=[
                    {"kind": "ATTEMPT_RECORD", "digest": retained["record_digest"], "label": "retained evaluator attempt"},
                ],
                payload={
                    "attempt_id": retained["attempt_id"],
                    "attempt_record_digest": retained["record_digest"],
                    "finding": f"{retained['reason_code']}; adapter output {adapter_result.output_digest[:12]}.",
                },
            )
            guard("experiment retention")
            experiment = _append(
                graph_path,
                records,
                experiment,
                campaign,
                results,
                graph_directory_fd=graph_directory_fd,
            )
            experiment_records.append(experiment)
            patch_by_experiment[experiment["record_id"]] = patch_path
            outcomes.append(
                RoleOutcome(
                    role["actor_id"],
                    role["role"],
                    lead["record_id"],
                    retained["attempt_id"],
                    CoordinationState.EVALUATED,
                    EvaluatorStatus(status),
                    retained["reason_code"],
                )
            )
        except (
            CoordinationError,
            CampaignError,
            InfrastructureError,
            ResearchGraphError,
            OSError,
            subprocess.SubprocessError,
        ) as exc:
            outcomes.append(
                RoleOutcome(
                    role["actor_id"],
                    role["role"],
                    lead_id,
                    attempt_id,
                    CoordinationState.COORDINATION_FAILED,
                    None,
                    _bounded_failure_reason(exc),
                )
            )
        finally:
            if adapter_result is not None:
                adapter_runs.append(
                    AdapterRunEvidence(
                        actor_id=role["actor_id"],
                        role=role["role"],
                        adapter_kind=role["adapter"]["kind"],
                        executable=adapter_result.executable,
                        output_digest=adapter_result.output_digest,
                        event_count=adapter_result.event_count,
                        duration_seconds=adapter_result.duration_seconds,
                        completed_at=adapter_result.completed_at,
                        patch_digest=patch_digest,
                        lead_id=lead_id,
                        attempt_id=attempt_id,
                        artifacts=adapter_result.artifacts,
                        executed_argv=(
                            adapter_result.executed_argv
                            or tuple(role["adapter"]["command"])
                        ),
                        campaign_identity={
                            "campaign_id": campaign["campaign_id"],
                            "campaign_digest": campaign_digest(campaign),
                            "upstream": campaign["upstream"],
                        },
                        edit_policy_identity={
                            "sha256": sha256_bytes(
                                canonical_json_bytes(campaign["challenge"])
                            ),
                            "allowed_paths": campaign["challenge"]["allowed_paths"],
                            "forbidden_paths": campaign["challenge"]["forbidden_paths"],
                        },
                        host=host_facts(),
                        runner_identity=coordinator_identity,
                        process_status=adapter_result.process_status,
                        returncode=adapter_result.returncode,
                        supervisor=(
                            adapter_result.supervisor
                            if adapter_result.supervisor is not None
                            else {}
                        ),
                        model_tokens=adapter_result.model_tokens,
                        run_id=run_id,
                        work_id=work_id,
                    )
                )
            if role_workspace is not None:
                if hidden_git_pointer is not None:
                    try:
                        guard("failed role worktree restoration")
                        _restore_worktree_git_pointer(role_workspace, hidden_git_pointer)
                    except OSError:
                        pass
                guard("role worktree cleanup")
                git(source, "worktree", "remove", "--force", str(role_workspace), check=False)
                shutil.rmtree(role_workspace, ignore_errors=True)
        if fatal_supervisor_error is not None:
            raise InfrastructureError(fatal_supervisor_error)

    candidates = [
        record
        for record in experiment_records
        if _attempt_record(results, record["payload"]["attempt_id"])["status"] == "RESEARCH_CANDIDATE"
    ]
    reproducers = (
        [plan["reproducer"]]
        if plan["schema_version"] == LEGACY_COORDINATION_SCHEMA_VERSION
        else plan["reproducers"]
    )
    selected = _select_reproduction_candidates(candidates, results, campaign, len(reproducers))
    reproductions: list[dict[str, Any]] = []
    reproduction_failures: list[tuple[str, str]] = []
    subject: dict[str, Any] | None = None
    for candidate, repro in zip(selected, reproducers, strict=False):
        subject_result = _attempt_record(results, candidate["payload"]["attempt_id"])
        try:
            guard("reproduction evaluation")
            reproduced = evaluator(
                campaign_path=campaign_path,
                source=source,
                patch_path=patch_by_experiment[candidate["record_id"]],
                candidate_id=subject_result["candidate_id"],
                agent_id=repro["actor_id"],
                agent_model=repro["model"],
                results_path=results_path,
                artifacts_root=artifacts_root,
                lab_root=lab_root,
            )
            guard("reproduction result loading")
            results = load_results(results_path)
            validate_results_for_campaign(campaign, results, artifacts_root)
            reproduced_result = _attempt_record(results, reproduced["attempt_id"])
            same = (
                reproduced_result["status"] == subject_result["status"]
                and reproduced_result["reason_code"] == subject_result["reason_code"]
                and reproduced_result["candidate_id"] == subject_result["candidate_id"]
                and reproduced_result["patch_digest"] == subject_result["patch_digest"]
                and reproduction_measurements_match(
                    campaign, subject_result, reproduced_result
                )
            )
            reproduction_result = (
                "INCONCLUSIVE"
                if reproduced_result["status"] == "INFRASTRUCTURE_FAILED"
                else "REPRODUCED" if same else "NOT_REPRODUCED"
            )
            reproduction_summary = {
                "REPRODUCED": "A fresh evaluator worktree reproduced the retained candidate and measurement.",
                "NOT_REPRODUCED": "Independent reproduction did not match the retained candidate measurement.",
                "INCONCLUSIVE": "Independent reproduction ended with an evaluator infrastructure failure.",
            }[reproduction_result]
            reproduction = _make_record(
                campaign=campaign,
                records=records,
                record_type="REPRODUCTION",
                title=f"Independent reproduction: {candidate['title']}",
                summary=reproduction_summary,
                author={"actor_id": repro["actor_id"], "role": "REPRODUCER", "model": repro["model"]},
                visibility="CAMPAIGN",
                island_id=None,
                parents=[_edge("REPRODUCES", candidate["record_id"])],
                evidence_refs=[{"kind": "ATTEMPT_RECORD", "digest": reproduced_result["record_digest"], "label": "independent evaluator attempt"}],
                payload={
                    "subject_record_id": candidate["record_id"],
                    "attempt_id": reproduced_result["attempt_id"],
                    "attempt_record_digest": reproduced_result["record_digest"],
                    "result": reproduction_result,
                    "method": "Fresh evaluator-owned worktree; compare candidate, outcome, and speedup against the frozen reproduction relation.",
                    "finding": reproduced_result["reason_code"],
                },
            )
            guard("reproduction retention")
            reproduction = _append(
                graph_path,
                records,
                reproduction,
                campaign,
                results,
                graph_directory_fd=graph_directory_fd,
            )
            reproductions.append(reproduction)
            if reproduction_result == "REPRODUCED" and subject is None:
                subject = candidate
        except (
            CoordinationError,
            CampaignError,
            InfrastructureError,
            ResearchGraphError,
            OSError,
            subprocess.SubprocessError,
        ) as exc:
            reproduction_failures.append((candidate["record_id"], _bounded_failure_reason(exc)))

    reproduction_failure = _reproduction_failure_summary(reproduction_failures, len(reproducers))
    handoff_allowed = subject is not None
    combined = experiment_records + reproductions
    if not combined:
        combined = lead_records
    if not combined:
        raise CoordinationError("coordinator produced no retained experiment evidence")
    guard("coordinator finalization")
    _require_unchanged_coordinator_identity(lab_root, coordinator_identity)
    decision = "HANDOFF" if handoff_allowed else "NO_FINALIST"
    serialized_adapter_runs = [_adapter_run_json(run) for run in adapter_runs]
    _verify_adapter_run_artifacts(serialized_adapter_runs, artifacts_root=artifacts_root)
    _verify_adapter_run_supervision(
        serialized_adapter_runs, profile=supervisor_profile
    )
    _verify_adapter_run_identity(serialized_adapter_runs)
    receipt = {
        "schema_version": COORDINATOR_RECEIPT_SCHEMA,
        "truth_label": COORDINATION_TRUTH_LABEL,
        "campaign_id": campaign["campaign_id"],
        "campaign_digest": campaign_digest(campaign),
        "plan_digest": sha256_bytes(canonical_json_bytes(plan)),
        "supervisor_profile_digest": supervisor_profile_digest(supervisor_profile),
        "research_mode": plan["research_mode"],
        "coordinator_identity": coordinator_identity,
        "role_outcomes": [_role_outcome_json(outcome) for outcome in outcomes],
        "adapter_runs": serialized_adapter_runs,
        "blindness_boundary": BLINDNESS_BOUNDARY,
        "strong_filesystem_blindness": False,
        "reproduction_failure": reproduction_failure,
        "decision": decision,
    }
    receipt_bytes = canonical_json_bytes(receipt)
    if len(receipt_bytes) > MAX_COORDINATOR_RECEIPT_BYTES:
        raise InfrastructureError("coordinator receipt exceeds its byte bound")
    receipt_digest = sha256_bytes(receipt_bytes)
    receipt_artifact = _retain_adapter_artifact(
        artifacts_root
        / "coordinator"
        / run_id
        / f"receipt-{receipt_digest}.json",
        receipt_bytes,
        artifacts_root=artifacts_root,
        kind="coordinator-receipt",
    )
    _verify_retained_artifact(
        receipt_artifact,
        artifacts_root=artifacts_root,
        maximum_bytes=MAX_COORDINATOR_RECEIPT_BYTES,
    )
    synthesizer = plan["synthesizer"]
    handoff = _make_record(
        campaign=campaign,
        records=records,
        record_type="FINALIST_HANDOFF",
        title="Finalist handoff" if handoff_allowed else "Campaign closed without a finalist",
        summary="One independently reproduced research candidate is ready for strict finalist evaluation." if handoff_allowed else "No research candidate met the independent reproduction gate.",
        author={"actor_id": synthesizer["actor_id"], "role": "SYNTHESIZER", "model": synthesizer["model"]},
        visibility="CAMPAIGN",
        island_id=None,
        parents=[_edge("COMBINES", record["record_id"]) for record in combined],
        evidence_refs=[
            {
                "kind": "ARTIFACT",
                "digest": receipt_artifact["sha256"],
                "label": "retained coordinator receipt",
            }
        ],
        payload={
            "decision": decision,
            "subject_record_id": subject["record_id"] if handoff_allowed and subject is not None else None,
            "rationale": (
                "Independent retained evidence matched the candidate and measurement."
                if handoff_allowed
                else (
                    f"Independent reproduction could not complete: {reproduction_failure}"
                    if reproduction_failure is not None
                    else "No candidate passed the complete research handoff rule."
                )
            ),
        },
    )
    handoff = _append(
        graph_path,
        records,
        handoff,
        campaign,
        results,
        graph_directory_fd=graph_directory_fd,
    )
    return {
        **receipt,
        "receipt_digest": receipt_digest,
        "receipt_artifact": receipt_artifact,
        "finalist_handoff_record_id": handoff["record_id"],
    }


def run_coordinator(
    *, campaign_path: Path, plan_path: Path, source: Path, results_path: Path,
    artifacts_root: Path, graph_path: Path, workspace_root: Path, lab_root: Path,
    run_id: str, work_id: str,
    work_identity_verifier: Callable[[str, str], bool],
    evaluator: Callable[..., dict[str, Any]],
    adapter_runner: Callable[..., AdapterResult] = run_adapter,
    path_guard: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Commit a complete coordinator graph atomically or preserve the prior graph.

    The evaluator is deliberately explicit. Live managed dispatch remains
    unavailable until one journal reservation can bind every coordinator attempt;
    rehearsals inject a non-production evaluator instead of inheriting a broken
    implicit run_candidate path.
    """
    def guard(operation: str) -> None:
        if path_guard is not None:
            path_guard(operation)

    _journal_run_id(run_id)
    _safe_id(work_id, "work_id")
    try:
        identity_verified = work_identity_verifier(run_id, work_id)
    except Exception as exc:
        raise CoordinationError("work identity is not an evaluator-owned reservation") from exc
    if identity_verified is not True:
        raise CoordinationError("work identity is not an evaluator-owned reservation")
    guard("coordinator graph staging")
    graph_path.parent.mkdir(parents=True, exist_ok=True)
    staging_parent = os.open(
        graph_path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    )
    try:
        _assert_directory_path_identity(
            graph_path.parent, staging_parent, "coordinator graph staging"
        )
        original = read_research_graph_snapshot_at(
            staging_parent, graph_path.name, graph_path
        )
        if original is None:
            raise CoordinationError("coordination graph does not exist")
    except Exception:
        os.close(staging_parent)
        raise
    staged_basename = (
        f".{graph_path.name}.coordination-{uuid.uuid4().hex}.tmp"
    )
    try:
        descriptor = os.open(
            staged_basename,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o600,
            dir_fd=staging_parent,
        )
    except Exception:
        os.close(staging_parent)
        raise
    staged_graph = graph_path.parent / staged_basename
    try:
        with os.fdopen(descriptor, "wb", closefd=True) as handle:
            handle.write(original)
            handle.flush()
            os.fsync(handle.fileno())
        receipt = _run_coordinator_staged(
            campaign_path=campaign_path,
            plan_path=plan_path,
            source=source,
            results_path=results_path,
            artifacts_root=artifacts_root,
            graph_path=staged_graph,
            workspace_root=workspace_root,
            lab_root=lab_root,
            run_id=run_id,
            work_id=work_id,
            adapter_runner=adapter_runner,
            evaluator=evaluator,
            path_guard=path_guard,
            graph_directory_fd=staging_parent,
        )
        guard("coordinator staged evidence loading")
        candidate = read_research_graph_snapshot_at(
            staging_parent, staged_basename, staged_graph
        )
        if candidate is None:
            raise InfrastructureError("staged coordinator graph disappeared")
        campaign = validate_campaign(load_json(campaign_path))
        if campaign_digest(campaign) != receipt.get("campaign_digest"):
            raise InfrastructureError(
                "campaign changed during coordinator finalization"
            )
        guard("coordinator result validation")
        final_results = load_results(results_path)
        validate_results_for_campaign(campaign, final_results, artifacts_root)
        _verify_retained_artifact(
            receipt["receipt_artifact"],
            artifacts_root=artifacts_root,
            maximum_bytes=MAX_COORDINATOR_RECEIPT_BYTES,
        )
        _verify_adapter_run_artifacts(
            receipt["adapter_runs"], artifacts_root=artifacts_root
        )
        plan = validate_coordination_plan(load_json(plan_path), campaign)
        if sha256_bytes(canonical_json_bytes(plan)) != receipt.get("plan_digest"):
            raise InfrastructureError(
                "coordination plan changed during finalization"
            )
        _verify_adapter_run_supervision(
            receipt["adapter_runs"], profile=plan["supervisor"]
        )
        guard("coordinator graph commit")
        _assert_directory_path_identity(
            graph_path.parent, staging_parent, "coordinator graph commit"
        )
        commit_research_graph_snapshot_at(
            staging_parent,
            graph_path.name,
            graph_path,
            expected=original,
            candidate=candidate,
            campaign=campaign,
            results=final_results,
        )
        _assert_directory_path_identity(
            graph_path.parent, staging_parent, "coordinator graph publication"
        )
        return receipt
    finally:
        primary_error = sys.exc_info()[1]
        cleanup_errors: list[str] = []
        for basename in (staged_basename, f".{staged_basename}.lock"):
            try:
                os.unlink(basename, dir_fd=staging_parent)
            except FileNotFoundError:
                pass
            except OSError as exc:
                cleanup_errors.append(f"{basename}: {exc}")
        try:
            os.fsync(staging_parent)
        except OSError as exc:
            cleanup_errors.append(f"staging parent fsync: {exc}")
        os.close(staging_parent)
        if cleanup_errors:
            detail = "coordinator temporary cleanup failed: " + "; ".join(
                cleanup_errors
            )
            if primary_error is not None:
                primary_error.add_note(detail)
            else:
                raise InfrastructureError(detail)

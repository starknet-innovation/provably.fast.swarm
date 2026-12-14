"""Internal issue #107: the preregistered experiment manifest.

A generated, strictly validated artifact that fixes every experimental
choice BEFORE results exist: identities, arms, budgets, stopping rules,
gates, retention and analysis. Anything not provably pinned here is not
part of the experiment. The manifest carries a truth label because a
protocol is not a result.

Design invariants:

* Exact-key, typed validation everywhere: an unknown or missing field is
  a typed error, never ignored.
* The three arms (graph coordination, an isolated group, and the sequential
  single-agent control) carry IDENTICAL aggregate budgets. The primary causal
  comparison is the same-roster isolated group versus graph coordination;
  the sequential arm is an additional control.
* Fields that would invite silent defaults (model pinning, cost recording,
  exclusions, boundaries) are required booleans/strings chosen explicitly.
"""
from __future__ import annotations

import copy
import datetime as dt
import hashlib
import json
from pathlib import Path
from typing import Any

from .adapter_closure import (
    AdapterClosureError,
    closure_contains_executable,
    validate_adapter_dependency_closure,
)
from .core import SAFE_ID_RE, validate_campaign
from .research_context import canonical_json_bytes, scope_for_campaign
from .research_graph import RFC3339_UTC_RE, campaign_digest
from .supervision import SupervisorError, supervisor_profile_digest, validate_supervisor_profile

EXPERIMENT_SCHEMA = "provably.fast/research-experiment/v2"
EXPERIMENT_TRUTH_LABEL = "PREREGISTERED_PROTOCOL_NOT_A_RESULT"

ARM_GRAPH_COORDINATION = "GRAPH_COORDINATION"
ARM_INDEPENDENT_GROUP = "INDEPENDENT_GROUP"
ARM_SEQUENTIAL_CONTROL = "SEQUENTIAL_CONTROL"
ARM_KINDS = frozenset({
    ARM_GRAPH_COORDINATION,
    ARM_INDEPENDENT_GROUP,
    ARM_SEQUENTIAL_CONTROL,
})
ARM_EVIDENCE_SHARING = {
    ARM_GRAPH_COORDINATION: "SHARED_EVIDENCE_GRAPH",
    ARM_INDEPENDENT_GROUP: "ISOLATED_SIBLING_SEARCH",
    ARM_SEQUENTIAL_CONTROL: "ISOLATED_SEQUENTIAL_SEARCH",
}
ARM_IDS = {
    ARM_GRAPH_COORDINATION: "graph-coordination",
    ARM_INDEPENDENT_GROUP: "independent-group",
    ARM_SEQUENTIAL_CONTROL: "sequential-control",
}
PRIMARY_PAIR_SLOT_IDS = ("explorer-1", "falsifier-1", "blind-explorer-1")
PRIMARY_PAIR_ROLE_ORDERS = {
    "OPEN_ENDED": ("OPEN_EXPLORER", "ADVERSARIAL_FALSIFIER", "BLIND_EXPLORER"),
    "HUMAN_SEEDED": ("SEEDED_EXPLORER", "ADVERSARIAL_FALSIFIER", "BLIND_EXPLORER"),
}
PRIMARY_PAIR_ASSIGNMENT_ORDER = PRIMARY_PAIR_SLOT_IDS
ADAPTER_KINDS = frozenset({"CODEX_JSONL", "CLAUDE_STREAM_JSON", "GENERIC_JSONL"})
FIXTURE_ADAPTER_COMMAND = ["no-model-rehearsal-fixture"]
FIXTURE_SOURCE_PATH = "pvfast_lab/experiment_rehearsal.py"
MAX_EXPERIMENT_REPETITIONS = 3

# The implementation surface whose behavior defines the arms. Digesting
# these files pins the exact code the experiment runs.
EXPERIMENT_IMPLEMENTATION_FILES = (
    "pvfast_lab/core.py",
    "pvfast_lab/adapter_closure.py",
    "pvfast_lab/coordination.py",
    "pvfast_lab/cli.py",
    "pvfast_lab/supervision.py",
    "pvfast_lab/managed_adapter.py",
    "pvfast_lab/participation.py",
    "pvfast_lab/research_bridge.py",
    "pvfast_lab/research_context.py",
    "pvfast_lab/research_graph.py",
    "pvfast_lab/research_policy.py",
    "pvfast_lab/research_work.py",
    "pvfast_lab/experiment_manifest.py",
    "pvfast_lab/experiment_rehearsal.py",
    "pvfast_lab/experiment_topology.py",
    "pvfast_lab/inert_gate.py",
    "schemas/agent-response-v1.json",
)

_BUDGET_KEYS = ("model_tokens", "evaluation_attempts", "cpu_build_seconds", "wall_seconds")


def _allocation_blocks(repetitions: int, seed: int) -> list[dict[str, Any]]:
    """Derive a stable, pre-result arm order for every paired block."""
    arm_ids = tuple(sorted(ARM_IDS.values()))
    blocks = []
    for index in range(repetitions):
        block_id = f"block-{index + 1:04d}"
        cycle = index // len(arm_ids)
        rotation = index % len(arm_ids)
        cycle_order = sorted(
            arm_ids,
            key=lambda arm_id: hashlib.sha256(
                f"{seed}:cycle-{cycle + 1:04d}:{arm_id}".encode("ascii")
            ).digest(),
        )
        arm_order = cycle_order[rotation:] + cycle_order[:rotation]
        blocks.append({"block_id": block_id, "arm_order": arm_order})
    return blocks


# ADAPTER_PROFILE_INVARIANT: executable-backed real adapters and the one
# canonical no-model fixture are disjoint profiles; neither identity type may
# be substituted for the other while preserving a valid preregistration.
def _validate_execution_identity(
    value: Any, *, adapter_kind: str, command: list[str], context: str
) -> dict[str, Any]:
    identity = _exact_keys(
        value,
        {"identity_type", "requested", "resolved_path", "name", "sha256",
         "implementation_files", "dependency_closure"},
        context,
    )
    _require(
        isinstance(identity["identity_type"], str)
        and identity["identity_type"] in {
            "EXECUTABLE_FILE_SET_SHA256", "REHEARSAL_FIXTURE_SOURCE_SHA256"
        },
        "MANIFEST_INVALID",
        f"{context} has an unsupported identity type",
    )
    _require(identity["requested"] == command[0], "MANIFEST_INVALID",
             f"{context} must bind the requested executable")
    _bounded_text(identity["resolved_path"], f"{context}.resolved_path", 1000)
    _bounded_text(identity["name"], f"{context}.name", 256)
    _sha256(identity["sha256"], f"{context}.sha256")
    implementation_files = identity["implementation_files"]
    _require(isinstance(implementation_files, list) and len(implementation_files) <= 10,
             "MANIFEST_INVALID", f"{context} implementation chain must be bounded")
    for item in implementation_files:
        item = _exact_keys(
            item, {"kind", "name", "path", "resolved_path", "sha256", "arguments"},
            f"{context} implementation file",
        )
        _require(
            isinstance(item["kind"], str)
            and item["kind"] in {"SHEBANG_INTERPRETER", "ENV_SELECTED_INTERPRETER"},
            "MANIFEST_INVALID",
            f"{context} implementation kind is unsupported",
        )
        for key in ("name", "path", "resolved_path"):
            _bounded_text(item[key], f"{context}.{key}", 1000)
        _sha256(item["sha256"], f"{context} implementation sha256")
        _require(
            isinstance(item["arguments"], list)
            and len(item["arguments"]) <= 1
            and all(
                isinstance(argument, str)
                and argument
                and len(argument) <= 256
                and all(ord(character) >= 32 and ord(character) != 127 for character in argument)
                for argument in item["arguments"]
            ),
            "MANIFEST_INVALID",
            f"{context} interpreter arguments must be a bounded argv array",
        )
    if identity["identity_type"] == "EXECUTABLE_FILE_SET_SHA256":
        _require(identity["resolved_path"].startswith("/"), "MANIFEST_INVALID",
                 f"{context} executable path must be absolute")
        _require(command != FIXTURE_ADAPTER_COMMAND, "MANIFEST_INVALID",
                 f"{context} executable cannot claim the rehearsal command")
        try:
            closure = validate_adapter_dependency_closure(identity["dependency_closure"])
        except AdapterClosureError as exc:
            raise ExperimentManifestError(exc.reason_code, str(exc)) from exc
        _require(
            closure_contains_executable(
                closure, Path(identity["resolved_path"]), identity["sha256"]
            ),
            "MANIFEST_INVALID",
            f"{context} dependency closure does not contain the resolved executable",
        )
        for item in implementation_files:
            _require(
                closure_contains_executable(
                    closure, Path(item["resolved_path"]), item["sha256"]
                ),
                "MANIFEST_INVALID",
                f"{context} dependency closure omits an interpreter implementation",
            )
    else:
        _require(
            adapter_kind == "GENERIC_JSONL"
            and command == FIXTURE_ADAPTER_COMMAND
            and identity["resolved_path"] == FIXTURE_SOURCE_PATH
            and identity["name"] == "experiment_rehearsal.py"
            and not implementation_files,
            "MANIFEST_INVALID",
            f"{context} must bind the canonical no-model rehearsal fixture",
        )
        _require(
            identity["dependency_closure"] is None,
            "MANIFEST_INVALID",
            f"{context} rehearsal fixture cannot claim a runtime dependency closure",
        )
    return identity


# TOOL_IDENTITY_INVARIANT: every slot binds a typed adapter, exact argv, resolved
# executable bytes and interpreter chain before dispatch; the primary arms must
# carry the same ordered assignments so evidence sharing remains the treatment.
def _validate_adapter(value: Any, context: str) -> dict[str, Any]:
    adapter = _exact_keys(value, {"kind", "command", "execution_identity"}, context)
    _require(isinstance(adapter["kind"], str) and adapter["kind"] in ADAPTER_KINDS,
             "MANIFEST_INVALID", "unknown adapter kind")
    command = adapter["command"]
    _require(
        isinstance(command, list)
        and 0 < len(command) <= 32
        and all(
            isinstance(token, str)
            and token
            and len(token) <= 512
            and "\0" not in token
            for token in command
        ),
        "MANIFEST_INVALID",
        f"{context} command must be a bounded argv array",
    )
    if adapter["kind"] == "CODEX_JSONL":
        _require(command == ["codex"], "MANIFEST_INVALID", "Codex command must be exact")
    elif adapter["kind"] == "CLAUDE_STREAM_JSON":
        _require(command == ["claude"], "MANIFEST_INVALID", "Claude command must be exact")
    else:
        _require(len(command) == 1, "MANIFEST_INVALID", "generic adapter command must be one token")
    _validate_execution_identity(
        adapter["execution_identity"], adapter_kind=adapter["kind"], command=command,
        context=f"{context} execution identity",
    )
    return adapter


def _validate_slot_adapters(value: Any) -> list[dict[str, Any]]:
    _require(
        isinstance(value, list) and len(value) == len(PRIMARY_PAIR_SLOT_IDS),
        "MANIFEST_INVALID",
        "slot adapters must assign every primary-pair slot exactly once",
    )
    for expected_slot, assignment in zip(PRIMARY_PAIR_SLOT_IDS, value, strict=True):
        _exact_keys(assignment, {"slot_id", "adapter"}, "slot adapter assignment")
        _require(
            assignment["slot_id"] == expected_slot,
            "MANIFEST_INVALID",
            "slot adapters must follow the frozen assignment order",
        )
        _validate_adapter(assignment["adapter"], "slot adapter")
    return value


# MATCHED_BUDGET_INVARIANT: every arm receives the same positive, exactly typed
# aggregate budget; wall time divides over the fixed roster so one supervisor
# profile enforces every primary slot and sequential iteration identically.
def _validate_per_arm_budget(value: Any) -> dict[str, int]:
    budget = _exact_keys(value, set(_BUDGET_KEYS), "per-arm budget")
    for key in _BUDGET_KEYS:
        _require(
            type(budget[key]) is int and budget[key] > 0,
            "MANIFEST_INVALID",
            f"arm budget {key} must be a positive integer",
        )
    _require(
        budget["wall_seconds"] % len(PRIMARY_PAIR_SLOT_IDS) == 0,
        "MANIFEST_INVALID",
        "arm wall budget must divide exactly across primary-pair slots",
    )
    return budget


def _slot_budgets(per_arm_budget: dict[str, int]) -> list[dict[str, int]]:
    """Allocate every aggregate budget deterministically by roster order."""
    budgets = [dict.fromkeys(_BUDGET_KEYS, 0) for _ in PRIMARY_PAIR_SLOT_IDS]
    for key in _BUDGET_KEYS:
        quotient, remainder = divmod(per_arm_budget[key], len(PRIMARY_PAIR_SLOT_IDS))
        _require(quotient > 0, "MANIFEST_INVALID",
                 f"arm budget {key} must fund every primary-pair slot")
        for index, budget in enumerate(budgets):
            budget[key] = quotient + (1 if index < remainder else 0)
    return budgets


def _validate_agent_supervisor_profile(value: Any) -> dict[str, Any]:
    _require(isinstance(value, dict), "MANIFEST_INVALID",
             "agent supervisor profile must be an object")
    stdout_bytes = value.get("stdout_bytes")
    stderr_bytes = value.get("stderr_bytes")
    wall_seconds = value.get("wall_seconds")
    _require(
        type(value.get("schema_version")) is int
        and type(stdout_bytes) is int and type(stderr_bytes) is int
        and type(wall_seconds) is int,
        "MANIFEST_INVALID",
        "agent supervisor profile version and limits must be explicit integers",
    )
    # SUPERVISOR_ENVIRONMENT_INVARIANT: externally supplied manifests reach the
    # shared validator only with a list containing string environment names.
    environment_allowlist = value.get("environment_allowlist")
    _require(
        isinstance(environment_allowlist, list)
        and all(isinstance(name, str) for name in environment_allowlist),
        "MANIFEST_INVALID",
        "agent supervisor environment_allowlist must be a string list",
    )
    try:
        return validate_supervisor_profile(
            value,
            wall_seconds=wall_seconds,
            max_output_bytes=stdout_bytes + stderr_bytes,
        )
    except SupervisorError as exc:
        raise ExperimentManifestError(
            "MANIFEST_INVALID", f"invalid agent supervisor profile: {exc}"
        ) from exc


class ExperimentManifestError(ValueError):
    def __init__(self, reason_code: str, detail: str) -> None:
        super().__init__(detail)
        self.reason_code = reason_code


def _require(condition: Any, reason_code: str, detail: str) -> None:
    if not condition:
        raise ExperimentManifestError(reason_code, detail)


def _exact_keys(value: Any, keys: set[str], context: str) -> dict[str, Any]:
    _require(isinstance(value, dict), "MANIFEST_INVALID", f"{context} must be an object")
    missing = keys - value.keys()
    unknown = value.keys() - keys
    _require(
        not missing and not unknown,
        "MANIFEST_INVALID",
        f"{context} keys mismatch; missing={sorted(missing)}, unknown={sorted(unknown)}",
    )
    return value


def _bounded_text(value: Any, context: str, maximum: int = 500) -> str:
    _require(
        isinstance(value, str) and value.strip() and len(value) <= maximum,
        "MANIFEST_INVALID",
        f"{context} must contain at most {maximum} characters",
    )
    return value


def _sha256(value: Any, context: str) -> str:
    _require(
        isinstance(value, str)
        and len(value) == 64
        and all(character in "0123456789abcdef" for character in value),
        "MANIFEST_INVALID",
        f"{context} must be a lowercase sha256",
    )
    return value


def _utc_timestamp(value: Any, context: str) -> str:
    _require(isinstance(value, str) and RFC3339_UTC_RE.fullmatch(value) is not None,
             "MANIFEST_INVALID",
             f"{context} must be an explicit UTC RFC3339 timestamp ending in Z")
    try:
        parsed = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ExperimentManifestError("MANIFEST_INVALID", f"{context} is not RFC3339") from exc
    _require(parsed.tzinfo == dt.timezone.utc, "MANIFEST_INVALID", f"{context} must be UTC")
    return value


def build_experiment_manifest(
    *,
    experiment_id: str,
    preregistered_at: str,
    campaign_path: str,
    campaign: dict[str, Any],
    implementation_identity: dict[str, Any],
    initial_context: dict[str, Any],
    repetitions: int,
    allocation_seed: int,
    per_arm_budget: dict[str, int],
    models: list[dict[str, Any]],
    slot_adapters: list[dict[str, Any]],
    agent_supervisor_profile: dict[str, Any],
    failure_budget: int,
) -> dict[str, Any]:
    """Assemble the manifest; construction validates before returning."""
    _require(
        type(repetitions) is int
        and 1 <= repetitions <= MAX_EXPERIMENT_REPETITIONS,
        "MANIFEST_INVALID",
        "repetitions must fit the bounded v1 experiment report",
    )
    _require(
        type(allocation_seed) is int and 0 <= allocation_seed < 2 ** 32,
        "MANIFEST_INVALID",
        "allocation seed must be an explicit uint32",
    )
    campaign = validate_campaign(campaign)
    scope = scope_for_campaign(campaign, None)
    slot_adapters = _validate_slot_adapters(slot_adapters)
    per_arm_budget = _validate_per_arm_budget(per_arm_budget)
    slot_budgets = _slot_budgets(per_arm_budget)
    supervisor_profile = _validate_agent_supervisor_profile(agent_supervisor_profile)
    _require(
        supervisor_profile["wall_seconds"] == slot_budgets[0]["wall_seconds"],
        "MANIFEST_INVALID",
        "agent supervisor wall_seconds must match each fixed iteration budget",
    )
    supervisor_digest = supervisor_profile_digest(supervisor_profile)
    mode = initial_context.get("mode") if isinstance(initial_context, dict) else None
    _require(
        isinstance(mode, str) and mode in PRIMARY_PAIR_ROLE_ORDERS,
        "MANIFEST_INVALID",
        "initial context mode is unsupported",
    )
    role_order = PRIMARY_PAIR_ROLE_ORDERS[mode]
    roster = [
        {"slot_id": slot_id, "role": role}
        for slot_id, role in zip(PRIMARY_PAIR_SLOT_IDS, role_order, strict=True)
    ]
    tool_assignments = [
        {
            "arm_id": arm_id,
            "slots": [
                {
                    "slot_id": item["slot_id"],
                    "model_binding": "ARM_MODEL_CONFIGURATION",
                    "adapter": copy.deepcopy(item["adapter"]),
                    "budget": dict(slot_budgets[index]),
                    "supervisor_profile_digest": supervisor_digest,
                }
                for index, item in enumerate(slot_adapters)
            ],
        }
        for arm_id in ("independent-group", "graph-coordination")
    ]
    manifest = {
        "schema": EXPERIMENT_SCHEMA,
        "truth_label": EXPERIMENT_TRUTH_LABEL,
        "experiment_id": experiment_id,
        "preregistered_at": preregistered_at,
        "source": {
            "campaign_path": campaign_path,
            "implementation": implementation_identity,
        },
        "campaign": {
            "campaign_id": campaign["campaign_id"],
            "campaign_digest": campaign_digest(campaign),
            "upstream_commit": scope["upstream_commit"],
            "upstream_tree": scope["upstream_tree"],
            "toolchain": scope["toolchain"],
            "workload_digest": scope["workload_digest"],
            "edit_policy_digest": scope["edit_policy_digest"],
            "measurement_policy_digest": scope["measurement_policy_digest"],
            "host_policy_digest": scope["host_policy_digest"],
        },
        "initial_context": dict(initial_context),
        "arms": [
            {
                "arm_id": "graph-coordination",
                "kind": ARM_GRAPH_COORDINATION,
                "evidence_sharing": "SHARED_EVIDENCE_GRAPH",
                "budget_scope": "PER_RESTARTED_RUN",
                "budget": dict(per_arm_budget),
            },
            {
                "arm_id": "independent-group",
                "kind": ARM_INDEPENDENT_GROUP,
                "evidence_sharing": "ISOLATED_SIBLING_SEARCH",
                "budget_scope": "PER_RESTARTED_RUN",
                "budget": dict(per_arm_budget),
            },
            {
                "arm_id": "sequential-control",
                "kind": ARM_SEQUENTIAL_CONTROL,
                "evidence_sharing": "ISOLATED_SEQUENTIAL_SEARCH",
                "budget_scope": "PER_RESTARTED_RUN",
                "budget": dict(per_arm_budget),
            },
        ],
        "models": models,
        "topology_contract": {
            "primary_pair_arms": ["independent-group", "graph-coordination"],
            "primary_pair_roster": roster,
            "primary_pair_tool_assignments": tool_assignments,
            "agent_supervisor": {
                "profile": copy.deepcopy(supervisor_profile),
                "profile_digest": supervisor_digest,
            },
            "sequential_assignment": {
                "slot_id": "sequential-control-1",
                "role": role_order[0],
                "model_binding": "ARM_MODEL_CONFIGURATION",
                "adapter": copy.deepcopy(slot_adapters[0]["adapter"]),
                "iteration_budgets": [dict(budget) for budget in slot_budgets],
                "aggregate_budget": dict(per_arm_budget),
                "supervisor_profile_digest": supervisor_digest,
            },
            "assignment_order": list(PRIMARY_PAIR_ASSIGNMENT_ORDER),
            "roster_policy": "SAME_SLOTS_MODELS_PROMPTS_AND_TOOLS",
            "prompt_binding": "BUILD_AGENT_PROMPT_SOURCE_IN_IMPLEMENTATION_IDENTITY",
            "sequential_policy": "ONE_AGENT_FULL_ARM_BUDGET_WITH_OWN_HISTORY",
        },
        "allocation": {
            "schema_version": 1,
            "randomization_seed": allocation_seed,
            "order_method": "SHA256_COUNTERBALANCED_ARM_ORDER_V1",
            "pairing_rule": "SAME_BLOCK_ID_ALL_ARMS_NO_POST_HOC_REPAIRING",
            "failure_policy": "RETAIN_BLOCK_NO_REASSIGNMENT",
            "blocks": _allocation_blocks(repetitions, allocation_seed),
        },
        "stopping_rule": {
            "kind": "BUDGET_OR_WALL_EXHAUSTION",
            "failure_budget": failure_budget,
            "intervention_policy": "END_RUN_RECORD_INTERVENTION_START_NEW_EXPERIMENT",
        },
        "finalist_rule": {"top_k": 1, "reproduction_allowance": 1},
        "aa_host_gate": {"required": True, "policy": "SAME_HOST_PAIRED_EXECUTION"},
        "retention": "RAW_RETAINED_READ_ONLY",
        "duplicate_equivalence": "PATCH_DIGEST_EQUALITY",
        "model_cost_policy": "RECORD_WHEN_AVAILABLE_NEVER_DEFAULT_ZERO",
        "screener_policy": {"inert_gate": "ENFORCED_TIER1", "timing_screener": "DISABLED"},
        "analysis": {
            "primary_outcome": "BEST_INDEPENDENTLY_REPRODUCED_PERFORMANCE_AT_FIXED_BUDGET",
            "primary_comparison": "INDEPENDENT_GROUP_VS_GRAPH_COORDINATION",
            "sequential_control": "ADDITIONAL_CONTROL_NOT_PRIMARY_CAUSAL_COMPARISON",
            "uncertainty": "PAIRED_DESCRIPTIVE_NOT_A_CLAIM",
            "repetitions": repetitions,
            "exclusions": "NONE_FAILED_RUNS_RETAINED_AND_VISIBLE",
        },
        "boundaries": {
            "development_vs_final": "FINAL_EVALUATION_ONLY_NO_TUNING",
            "challenge_instance_policy": "OPERATOR_HELD_NOT_SECRET_FROM_EVALUATOR_HOST",
        },
    }
    validate_experiment_manifest(manifest)
    return manifest


def validate_experiment_manifest(value: Any) -> dict[str, Any]:
    """Strict validation of a loaded manifest; every field is pinned."""
    _exact_keys(
        value,
        {
            "schema", "truth_label", "experiment_id", "preregistered_at",
            "source", "campaign", "initial_context", "arms", "models",
            "topology_contract", "allocation", "stopping_rule",
            "finalist_rule", "aa_host_gate", "retention",
            "duplicate_equivalence", "model_cost_policy", "screener_policy",
            "analysis", "boundaries",
        },
        "manifest",
    )
    _require(value["schema"] == EXPERIMENT_SCHEMA, "MANIFEST_INVALID", "unsupported schema")
    _require(
        value["truth_label"] == EXPERIMENT_TRUTH_LABEL,
        "MANIFEST_INVALID", "manifest must carry the preregistration truth label",
    )
    _bounded_text(value["experiment_id"], "experiment_id", 128)
    _utc_timestamp(value["preregistered_at"], "preregistered_at")

    source = _exact_keys(
        value["source"], {"campaign_path", "implementation"}, "source"
    )
    _bounded_text(source["campaign_path"], "source.campaign_path", 400)
    implementation = _exact_keys(
        source["implementation"],
        {"schema_version", "identity_type", "files", "digest"},
        "source.implementation",
    )
    _require(
        implementation["schema_version"] == 1,
        "MANIFEST_INVALID", "unsupported implementation identity schema",
    )
    _require(
        isinstance(implementation["files"], dict)
        and set(implementation["files"]) == set(EXPERIMENT_IMPLEMENTATION_FILES),
        "MANIFEST_INVALID", "implementation identity file set mismatch",
    )
    for name, digest in implementation["files"].items():
        _require(name in EXPERIMENT_IMPLEMENTATION_FILES, "MANIFEST_INVALID",
                 "implementation identity contains an unknown path")
        _sha256(digest, f"implementation file {name}")
    _sha256(implementation["digest"], "implementation digest")
    _require(
        implementation["digest"]
        == hashlib.sha256(canonical_json_bytes(implementation["files"])).hexdigest(),
        "MANIFEST_INVALID", "implementation aggregate digest mismatch",
    )
    _require(
        implementation["identity_type"] == "SOURCE_FILE_SET_SHA256",
        "MANIFEST_INVALID", "unsupported implementation identity type",
    )

    campaign = _exact_keys(
        value["campaign"],
        {"campaign_id", "campaign_digest", "upstream_commit", "upstream_tree",
         "toolchain", "workload_digest", "edit_policy_digest",
         "measurement_policy_digest", "host_policy_digest"},
        "campaign",
    )
    _require(
        isinstance(campaign["campaign_id"], str)
        and SAFE_ID_RE.fullmatch(campaign["campaign_id"]) is not None,
        "MANIFEST_INVALID",
        "campaign.campaign_id must be a safe bounded identifier",
    )
    for key, field in (
        ("campaign_digest", "campaign_digest"),
        ("workload_digest", "workload_digest"),
        ("edit_policy_digest", "edit_policy_digest"),
        ("measurement_policy_digest", "measurement_policy_digest"),
        ("host_policy_digest", "host_policy_digest"),
    ):
        _sha256(campaign[key], f"campaign.{field}")
    for key in ("upstream_commit", "upstream_tree"):
        _require(
            isinstance(campaign[key], str) and len(campaign[key]) == 40
            and all(character in "0123456789abcdef" for character in campaign[key]),
            "MANIFEST_INVALID", f"campaign.{key} must be a lowercase 40-hex git object id",
        )
    _bounded_text(campaign["toolchain"], "campaign.toolchain", 64)

    initial = _exact_keys(
        value["initial_context"],
        {"mode", "seed_record_id", "graph_snapshot_digest", "treatment_difference"},
        "initial_context",
    )
    _require(
        isinstance(initial["mode"], str)
        and initial["mode"] in {"OPEN_ENDED", "HUMAN_SEEDED"},
        "MANIFEST_INVALID", "initial context mode is unsupported",
    )
    _require(
        isinstance(initial["graph_snapshot_digest"], str)
        and len(initial["graph_snapshot_digest"]) == 64
        and all(character in "0123456789abcdef" for character in initial["graph_snapshot_digest"]),
        "MANIFEST_INVALID", "initial graph snapshot digest must be lowercase sha256",
    )
    if initial["mode"] == "OPEN_ENDED":
        _require(initial["seed_record_id"] is None, "MANIFEST_INVALID",
                 "open-ended experiments must not invent a seed")
    else:
        _bounded_text(initial["seed_record_id"], "initial_context.seed_record_id", 128)
    _require(
        initial["treatment_difference"] == "INDEPENDENT_VS_GRAPH_EVIDENCE_SHARING_ONLY",
        "MANIFEST_INVALID",
        "communication structure must be the only treatment difference",
    )

    arms = value["arms"]
    _require(isinstance(arms, list) and len(arms) == 3, "MANIFEST_INVALID",
             "the comparison needs exactly three arms")
    kinds = []
    budgets = []
    for arm in arms:
        _exact_keys(
            arm,
            {"arm_id", "kind", "evidence_sharing", "budget_scope", "budget"},
            "arm",
        )
        _bounded_text(arm["arm_id"], "arm_id", 128)
        _require(
            isinstance(arm["kind"], str) and arm["kind"] in ARM_KINDS,
            "MANIFEST_INVALID",
            "unknown arm kind",
        )
        _require(
            isinstance(arm["evidence_sharing"], str)
            and arm["evidence_sharing"] in {
                "SHARED_EVIDENCE_GRAPH",
                "ISOLATED_SIBLING_SEARCH",
                "ISOLATED_SEQUENTIAL_SEARCH",
            },
            "MANIFEST_INVALID", "unknown evidence sharing rule",
        )
        _require(
            arm["evidence_sharing"] == ARM_EVIDENCE_SHARING[arm["kind"]],
            "MANIFEST_INVALID",
            "arm kind and evidence-sharing policy must use the canonical pairing",
        )
        _require(
            arm["arm_id"] == ARM_IDS[arm["kind"]],
            "MANIFEST_INVALID",
            "arm kind and identifier must use the canonical pairing",
        )
        _require(
            arm["budget_scope"] == "PER_RESTARTED_RUN",
            "MANIFEST_INVALID",
            "arm budgets must apply independently to each restarted run",
        )
        kinds.append(arm["kind"])
        budget = _exact_keys(arm["budget"], set(_BUDGET_KEYS), "arm.budget")
        for key in _BUDGET_KEYS:
            _require(type(budget[key]) is int and budget[key] > 0, "MANIFEST_INVALID",
                     f"arm budget {key} must be a positive integer")
        budgets.append(tuple(budget[key] for key in _BUDGET_KEYS))
    _require(
        sorted(kinds) == sorted(ARM_KINDS),
        "MANIFEST_INVALID",
        "graph-coordination, independent-group, and sequential-control arms are required",
    )
    _require(
        len({arm["arm_id"] for arm in arms}) == len(arms),
        "MANIFEST_INVALID", "experiment arm identifiers must be unique",
    )
    _require(
        len(set(budgets)) == 1,
        "MANIFEST_BUDGETS_UNMATCHED",
        "arms must carry identical budgets; matched budgets are structural",
    )

    models = value["models"]
    _require(isinstance(models, list) and len(models) == 3, "MANIFEST_INVALID",
             "the matched comparison requires exactly one model configuration per arm")
    arm_ids = {arm["arm_id"] for arm in arms}
    for model in models:
        _exact_keys(
            model,
            {"arm_id", "provider", "model_id", "context_limit",
             "proposal_settings", "pinned_versions"},
            "model",
        )
        _require(
            isinstance(model["arm_id"], str) and model["arm_id"] in arm_ids,
            "MANIFEST_INVALID",
            "model names an unknown arm",
        )
        _bounded_text(model["provider"], "model.provider", 128)
        _bounded_text(model["model_id"], "model.model_id", 256)
        _require(type(model["context_limit"]) is int and model["context_limit"] > 0,
                 "MANIFEST_INVALID", "model context limit must be a positive integer")
        settings = model["proposal_settings"]
        if model["provider"] == "FIXTURE":
            # FIXTURE_SETTINGS_BOUND_INVARIANT: untrusted fixture text is a
            # bounded string before cross-arm canonicalization or comparison.
            _require(
                isinstance(settings, str),
                "MANIFEST_INVALID",
                "fixture proposal settings must be a string",
            )
            _bounded_text(settings, "fixture proposal settings", 64)
        else:
            _exact_keys(settings, {"schema_version", "temperature", "top_p", "seed",
                                   "max_output_tokens", "stop"}, "proposal settings")
            _require(type(settings["schema_version"]) is int and settings["schema_version"] == 1,
                     "MANIFEST_INVALID", "unsupported proposal settings schema")
            for key, lower, upper in (("temperature", 0, 2), ("top_p", 0, 1)):
                _require(type(settings[key]) in (int, float) and lower <= settings[key] <= upper,
                         "MANIFEST_INVALID", f"invalid proposal setting {key}")
            _require(type(settings["seed"]) is int and 0 <= settings["seed"] < 2 ** 32,
                     "MANIFEST_INVALID", "proposal seed must be an explicit uint32")
            _require(type(settings["max_output_tokens"]) is int
                     and 0 < settings["max_output_tokens"] <= model["context_limit"],
                     "MANIFEST_INVALID", "invalid proposal output token limit")
            _require(type(settings["stop"]) is list and len(settings["stop"]) <= 4,
                     "MANIFEST_INVALID", "proposal stop must be an explicit bounded list")
            for stop in settings["stop"]:
                _bounded_text(stop, "proposal stop", 200)
            _require(len(set(settings["stop"])) == len(settings["stop"]),
                     "MANIFEST_INVALID", "duplicate proposal stop sequence")
        pins = model["pinned_versions"]
        _require(
            isinstance(pins, dict) and 0 < len(pins) <= 32,
            "MANIFEST_INVALID", "model pins must be a non-empty bounded mapping",
        )
        for key, pinned in pins.items():
            _bounded_text(key, "model pin name", 128)
            _bounded_text(pinned, f"model pin {key}", 256)
    _require(
        {model["arm_id"] for model in models} == arm_ids,
        "MANIFEST_INVALID", "each arm must have exactly one model configuration",
    )
    model_settings = [
        {key: value for key, value in model.items() if key != "arm_id"}
        for model in sorted(models, key=lambda item: item["arm_id"])
    ]
    # MODEL_PARITY_INVARIANT: provider, model, context, proposal settings and
    # version pins must have byte-identical canonical JSON across all arms.
    _require(
        len({canonical_json_bytes(settings) for settings in model_settings}) == 1,
        "MANIFEST_MODELS_UNMATCHED",
        "model, provider, context and proposal settings must match across arms",
    )
    # FIXTURE_MODEL_IDENTITY_INVARIANT: the reserved provider denotes exactly
    # one evaluator-owned no-model profile; its identity, context, settings and
    # version pin cannot vary while retaining the rehearsal truth label.
    _require(
        all(
            {
                "model_id": model["model_id"],
                "context_limit": model["context_limit"],
                "proposal_settings": model["proposal_settings"],
                "pinned_versions": model["pinned_versions"],
            }
            == {
                "model_id": "no-model-rehearsal-fixture",
                "context_limit": 1,
                "proposal_settings": "deterministic fixture proposal",
                "pinned_versions": {"fixture": "rehearsal-1"},
            }
            for model in models
            if model["provider"] == "FIXTURE"
        ),
        "MANIFEST_INVALID",
        "fixture model configuration must match the canonical no-model rehearsal",
    )
    # Causal isolation requires roster identity, role order, prompts, models and
    # concrete adapter argv to be fixed before either primary arm executes.
    topology = _exact_keys(
        value["topology_contract"],
        {"primary_pair_arms", "primary_pair_roster", "assignment_order",
         "primary_pair_tool_assignments", "agent_supervisor", "sequential_assignment",
         "roster_policy", "prompt_binding", "sequential_policy"},
        "topology_contract",
    )
    _require(
        topology["primary_pair_arms"] == ["independent-group", "graph-coordination"],
        "MANIFEST_INVALID", "primary-pair arms must use the frozen order",
    )
    _require(
        topology["primary_pair_roster"] == [
            {"slot_id": slot_id, "role": role}
            for slot_id, role in zip(
                PRIMARY_PAIR_SLOT_IDS,
                PRIMARY_PAIR_ROLE_ORDERS[initial["mode"]],
                strict=True,
            )
        ]
        and topology["assignment_order"] == list(PRIMARY_PAIR_ASSIGNMENT_ORDER),
        "MANIFEST_INVALID", "primary-pair roster and assignment order must remain fixed",
    )
    tool_assignments = topology["primary_pair_tool_assignments"]
    supervisor = _exact_keys(
        topology["agent_supervisor"], {"profile", "profile_digest"},
        "topology agent supervisor",
    )
    supervisor_profile = _validate_agent_supervisor_profile(supervisor["profile"])
    _sha256(supervisor["profile_digest"], "topology agent supervisor digest")
    _require(
        supervisor["profile_digest"] == supervisor_profile_digest(supervisor_profile),
        "MANIFEST_INVALID",
        "agent supervisor profile digest mismatch",
    )
    expected_arm_budget = _validate_per_arm_budget(
        dict(zip(_BUDGET_KEYS, budgets[0], strict=True))
    )
    expected_slot_budgets = _slot_budgets(expected_arm_budget)
    _require(
        supervisor_profile["wall_seconds"] == expected_slot_budgets[0]["wall_seconds"],
        "MANIFEST_INVALID",
        "agent supervisor wall_seconds must match each fixed iteration budget",
    )
    _require(
        isinstance(tool_assignments, list) and len(tool_assignments) == 2,
        "MANIFEST_INVALID",
        "both primary arms must bind concrete tool assignments",
    )
    normalized_slots = []
    for expected_arm, assignment in zip(
        ("independent-group", "graph-coordination"), tool_assignments, strict=True
    ):
        _exact_keys(assignment, {"arm_id", "slots"}, "primary-pair tool assignment")
        _require(
            assignment["arm_id"] == expected_arm,
            "MANIFEST_INVALID",
            "primary-pair tool assignments must use the frozen arm order",
        )
        slots = assignment["slots"]
        _require(
            isinstance(slots, list) and len(slots) == len(PRIMARY_PAIR_SLOT_IDS),
            "MANIFEST_INVALID",
            "each primary arm must assign every roster slot",
        )
        normalized = []
        for expected_slot, slot in zip(PRIMARY_PAIR_SLOT_IDS, slots, strict=True):
            _exact_keys(
                slot,
                {"slot_id", "model_binding", "adapter", "budget",
                 "supervisor_profile_digest"},
                "tool slot",
            )
            _require(slot["slot_id"] == expected_slot, "MANIFEST_INVALID",
                     "tool slots must follow the frozen assignment order")
            _require(slot["model_binding"] == "ARM_MODEL_CONFIGURATION", "MANIFEST_INVALID",
                     "tool slot must bind the matched arm model")
            _require(
                slot["budget"] == expected_slot_budgets[len(normalized)],
                "MANIFEST_INVALID",
                "primary-pair slot budgets must use the frozen allocation",
            )
            _require(
                slot["supervisor_profile_digest"] == supervisor["profile_digest"],
                "MANIFEST_INVALID",
                "primary-pair slots must bind the frozen supervisor profile",
            )
            adapter = _validate_adapter(slot["adapter"], "tool slot adapter")
            normalized.append({
                "slot_id": slot["slot_id"],
                "model_binding": slot["model_binding"],
                "adapter": adapter,
                "budget": slot["budget"],
                "supervisor_profile_digest": slot["supervisor_profile_digest"],
            })
        normalized_slots.append(normalized)
    _require(
        canonical_json_bytes(normalized_slots[0]) == canonical_json_bytes(normalized_slots[1]),
        "MANIFEST_INVALID",
        "primary arms must bind identical concrete tool assignments",
    )
    fixture_profile = all(model["provider"] == "FIXTURE" for model in models)
    for slot in normalized_slots[0]:
        identity = slot["adapter"]["execution_identity"]
        is_fixture_identity = identity["identity_type"] == "REHEARSAL_FIXTURE_SOURCE_SHA256"
        _require(
            fixture_profile == is_fixture_identity,
            "MANIFEST_INVALID",
            "model and adapter identities must use the same real-or-rehearsal profile",
        )
        if is_fixture_identity:
            _require(
                identity["sha256"] == implementation["files"][FIXTURE_SOURCE_PATH],
                "MANIFEST_INVALID",
                "rehearsal adapter must bind the pinned fixture source",
            )
    sequential = _exact_keys(
        topology["sequential_assignment"],
        {"slot_id", "role", "model_binding", "adapter", "iteration_budgets",
         "aggregate_budget",
         "supervisor_profile_digest"},
        "sequential assignment",
    )
    _require(
        sequential["slot_id"] == "sequential-control-1"
        and sequential["role"] == PRIMARY_PAIR_ROLE_ORDERS[initial["mode"]][0]
        and sequential["model_binding"] == "ARM_MODEL_CONFIGURATION"
        and sequential["iteration_budgets"] == expected_slot_budgets
        and sequential["aggregate_budget"] == expected_arm_budget
        and sequential["supervisor_profile_digest"] == supervisor["profile_digest"],
        "MANIFEST_INVALID",
        "sequential control must bind its frozen role, model, iterations and supervisor",
    )
    sequential_adapter = _validate_adapter(
        sequential["adapter"], "sequential assignment adapter"
    )
    _require(
        canonical_json_bytes(sequential_adapter)
        == canonical_json_bytes(normalized_slots[0][0]["adapter"]),
        "MANIFEST_INVALID",
        "sequential control must use the matched explorer adapter",
    )
    _require(
        topology["roster_policy"] == "SAME_SLOTS_MODELS_PROMPTS_AND_TOOLS"
        and topology["prompt_binding"]
        == "BUILD_AGENT_PROMPT_SOURCE_IN_IMPLEMENTATION_IDENTITY"
        and topology["sequential_policy"]
        == "ONE_AGENT_FULL_ARM_BUDGET_WITH_OWN_HISTORY",
        "MANIFEST_INVALID", "unsupported topology contract",
    )

    stopping = _exact_keys(
        value["stopping_rule"], {"kind", "failure_budget", "intervention_policy"},
        "stopping_rule",
    )
    _require(stopping["kind"] == "BUDGET_OR_WALL_EXHAUSTION", "MANIFEST_INVALID",
             "unsupported stopping rule")
    _require(type(stopping["failure_budget"]) is int and stopping["failure_budget"] >= 0,
             "MANIFEST_INVALID", "failure budget must be a non-negative integer")
    _bounded_text(stopping["intervention_policy"], "stopping_rule.intervention_policy", 200)

    # Internal issue #101: pinned to the only implemented rule. coordination.py selects a
    # single reproduction subject (the raw point-estimate max) and hands off one
    # finalist, so a manifest must not preregister a k no implementation honors.
    # Relaxing this pin is a deliberate experiment-design change, not a default.
    finalist = _exact_keys(
        value["finalist_rule"], {"top_k", "reproduction_allowance"}, "finalist_rule"
    )
    for key in ("top_k", "reproduction_allowance"):
        _require(finalist[key] == 1 and type(finalist[key]) is int, "MANIFEST_INVALID",
                 f"finalist_rule.{key} must be 1; only top-1 reproduction is implemented")

    gate = _exact_keys(value["aa_host_gate"], {"required", "policy"}, "aa_host_gate")
    _require(gate["required"] is True, "MANIFEST_INVALID", "the A/A host gate is required")
    _require(gate["policy"] == "SAME_HOST_PAIRED_EXECUTION", "MANIFEST_INVALID",
             "unsupported A/A gate policy")
    _require(value["retention"] == "RAW_RETAINED_READ_ONLY", "MANIFEST_INVALID",
             "raw retention is mandatory")
    _require(value["duplicate_equivalence"] == "PATCH_DIGEST_EQUALITY", "MANIFEST_INVALID",
             "unsupported duplicate equivalence rule")
    _require(
        value["model_cost_policy"] == "RECORD_WHEN_AVAILABLE_NEVER_DEFAULT_ZERO",
        "MANIFEST_INVALID", "unsupported model cost policy",
    )
    screener = _exact_keys(
        value["screener_policy"], {"inert_gate", "timing_screener"}, "screener_policy"
    )
    _require(screener["inert_gate"] == "ENFORCED_TIER1", "MANIFEST_INVALID",
             "tier-1 inert gate enforcement is the frozen choice")
    _require(screener["timing_screener"] == "DISABLED", "MANIFEST_INVALID",
             "the timing screener is disabled for the first comparison (internal #99/internal #107)")

    analysis = _exact_keys(
        value["analysis"],
        {"primary_outcome", "primary_comparison", "sequential_control",
         "uncertainty", "repetitions", "exclusions"},
        "analysis",
    )
    _require(
        analysis["primary_outcome"]
        == "BEST_INDEPENDENTLY_REPRODUCED_PERFORMANCE_AT_FIXED_BUDGET",
        "MANIFEST_INVALID", "unsupported primary outcome",
    )
    _require(
        analysis["primary_comparison"] == "INDEPENDENT_GROUP_VS_GRAPH_COORDINATION",
        "MANIFEST_INVALID", "unsupported primary comparison",
    )
    _require(
        analysis["sequential_control"]
        == "ADDITIONAL_CONTROL_NOT_PRIMARY_CAUSAL_COMPARISON",
        "MANIFEST_INVALID", "unsupported sequential-control interpretation",
    )
    _require(
        analysis["uncertainty"] == "PAIRED_DESCRIPTIVE_NOT_A_CLAIM",
        "MANIFEST_INVALID", "unsupported uncertainty method",
    )
    _require(type(analysis["repetitions"]) is int and analysis["repetitions"] >= 1,
             "MANIFEST_INVALID", "repetitions must be chosen before results and be at least 1")
    _require(
        analysis["repetitions"] <= MAX_EXPERIMENT_REPETITIONS,
        "MANIFEST_INVALID",
        "repetitions must fit the bounded v1 experiment report",
    )
    _bounded_text(analysis["exclusions"], "analysis.exclusions", 400)

    # Allocation is evaluator-owned and pre-result: seeded order, block pairing,
    # and failed-block retention cannot be selected or repaired after outcomes.
    allocation = _exact_keys(
        value["allocation"],
        {"schema_version", "randomization_seed", "order_method", "pairing_rule",
         "failure_policy", "blocks"},
        "allocation",
    )
    _require(type(allocation["schema_version"]) is int and allocation["schema_version"] == 1,
             "MANIFEST_INVALID",
             "unsupported allocation schema")
    _require(
        type(allocation["randomization_seed"]) is int
        and 0 <= allocation["randomization_seed"] < 2 ** 32,
        "MANIFEST_INVALID", "allocation seed must be an explicit uint32",
    )
    _require(
        allocation["order_method"] == "SHA256_COUNTERBALANCED_ARM_ORDER_V1"
        and allocation["pairing_rule"] == "SAME_BLOCK_ID_ALL_ARMS_NO_POST_HOC_REPAIRING"
        and allocation["failure_policy"] == "RETAIN_BLOCK_NO_REASSIGNMENT",
        "MANIFEST_INVALID", "unsupported allocation policy",
    )
    expected_blocks = _allocation_blocks(
        analysis["repetitions"], allocation["randomization_seed"]
    )
    _require(
        allocation["blocks"] == expected_blocks,
        "MANIFEST_INVALID",
        "allocation blocks and arm order must match the preregistered seed",
    )

    boundaries = _exact_keys(
        value["boundaries"], {"development_vs_final", "challenge_instance_policy"}, "boundaries"
    )
    _require(
        boundaries["development_vs_final"] == "FINAL_EVALUATION_ONLY_NO_TUNING",
        "MANIFEST_INVALID", "unsupported development/final boundary",
    )
    _require(
        boundaries["challenge_instance_policy"] == "OPERATOR_HELD_NOT_SECRET_FROM_EVALUATOR_HOST",
        "MANIFEST_INVALID", "unsupported challenge instance policy",
    )
    return value


def manifest_digest(manifest: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_json_bytes(manifest)).hexdigest()


def decode_manifest(raw: bytes) -> dict[str, Any]:
    def reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        value: dict[str, Any] = {}
        for key, item in pairs:
            if key in value:
                raise ExperimentManifestError(
                    "MANIFEST_INVALID", f"manifest contains duplicate key: {key}"
                )
            value[key] = item
        return value

    try:
        value = json.loads(raw.decode("ascii"), object_pairs_hook=reject_duplicates)
    except ExperimentManifestError:
        raise
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ExperimentManifestError("MANIFEST_INVALID", "manifest is not valid JSON") from exc
    validated = validate_experiment_manifest(value)
    _require(
        raw == canonical_json_bytes(validated),
        "MANIFEST_INVALID", "manifest bytes are not canonical JSON",
    )
    return validated

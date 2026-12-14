"""Deterministic advisory selection. No subprocesses, claims or measurements."""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass
from itertools import combinations
from typing import Any

from .research_graph import reproduction_counts
from .research_context import (
    MAX_TASK_BYTES,
    ContextLimits,
    ResearchError,
    ResearchSnapshot,
    ResearchStore,
    build_context_packet,
    canonical_json_bytes,
    digest,
    exact_keys,
    require,
    seal,
)

POLICY_SCHEMA = "provably.fast/research-policy/v1"
DECISION_SCHEMA = "provably.fast/research-decision/v1"
TASK_SCHEMA = "provably.fast/agent-task/v3"
ACTION_CYCLE = ("OPEN_EXPLORATION", "TEST_LEAD", "REFUTE_RECORD", "EXTEND_RECORD",
                "COMBINE_LEADS", "REPRODUCE_EXPERIMENT")


@dataclass(frozen=True)
class ResearchPolicy:
    action_cycle: tuple[str, ...] = ACTION_CYCLE
    inconclusive_retry_limit: int = 1
    reproduction_limit: int = 2
    max_alternatives: int = 12
    max_combinations: int = 8
    max_branch_attempts: int = 3

    def value(self) -> dict[str, Any]:
        require(type(self.action_cycle) is tuple and bool(self.action_cycle)
                and all(type(action) is str for action in self.action_cycle)
                and len(set(self.action_cycle)) == len(self.action_cycle)
                and all(action in ACTION_CYCLE for action in self.action_cycle),
                "POLICY_INVALID", "Unknown, empty or duplicated action cycle")
        for value, low, high in ((self.inconclusive_retry_limit, 0, 3), (self.reproduction_limit, 1, 3),
                                 (self.max_alternatives, 1, 32), (self.max_combinations, 0, 16),
                                 (self.max_branch_attempts, 1, 20)):
            require(type(value) is int and low <= value <= high, "POLICY_INVALID", "Invalid policy bound")
        return {"schema": POLICY_SCHEMA, "action_cycle": list(self.action_cycle),
                "inconclusive_retry_limit": self.inconclusive_retry_limit,
                "reproduction_limit": self.reproduction_limit, "max_alternatives": self.max_alternatives,
                "max_combinations": self.max_combinations, "max_branch_attempts": self.max_branch_attempts}

    @property
    def identity(self) -> str:
        return digest(POLICY_SCHEMA, self.value())

    @classmethod
    def from_json(cls, value: Any) -> ResearchPolicy:
        exact_keys(value, {"schema", "action_cycle", "inconclusive_retry_limit", "reproduction_limit",
                           "max_alternatives", "max_combinations", "max_branch_attempts"})
        require(value["schema"] == POLICY_SCHEMA and type(value["action_cycle"]) is list,
                "POLICY_INVALID", "Unsupported policy schema")
        policy = cls(tuple(value["action_cycle"]), value["inconclusive_retry_limit"],
                     value["reproduction_limit"], value["max_alternatives"],
                     value["max_combinations"], value["max_branch_attempts"])
        policy.value()
        return policy


@dataclass(frozen=True)
class SelectionState:
    """Caller-owned scheduling input, not proof that a BYO budget is enforced."""

    cursor: int = 0
    remaining_tasks: int | None = None

    def value(self) -> dict[str, Any]:
        require(type(self.cursor) is int and 0 <= self.cursor <= 1_000_000,
                "BUDGET_INVALID", "Invalid scheduling cursor")
        require(self.remaining_tasks is None or type(self.remaining_tasks) is int
                and 0 <= self.remaining_tasks <= 1_000_000, "BUDGET_INVALID", "Invalid remaining tasks")
        return {"cursor": self.cursor, "remaining_tasks": self.remaining_tasks,
                "authority": "ADVISORY_CALLER_STATE_NOT_A_RESOURCE_RESERVATION"}


def _action(view: dict[str, Any], policy: ResearchPolicy, name: str, subjects: list[str], reason: str) -> dict[str, Any]:
    subjects = sorted(subjects)
    bindings = [{"record_id": key, "patch_digest": view["attempts"].get(key, {}).get("patch_digest")}
                for key in subjects]
    work = {"campaign_digest": view["campaign_digest"], "action": name, "subjects": bindings,
            "upstream": view["upstream"], "mode": view["mode"], "policy_digest": policy.identity}
    return {"action": name, "subject_ids": subjects, "work_key": digest("research-work/v1", work),
            "reason_code": reason}


def reproduction_candidates(snapshot: ResearchSnapshot, policy: ResearchPolicy) -> list[str]:
    policy.value()
    view = snapshot.value()
    candidates = []
    reproductions: dict[str, list[dict[str, Any]]] = {}
    by_id = {record["record_id"]: record for record in view["records"]}
    for record in view["records"]:
        subject = record["payload"].get("subject_record_id") if record["record_type"] == "REPRODUCTION" else None
        # An author's own re-run neither settles nor exhausts reproduction (internal #363).
        if subject in by_id and reproduction_counts(record, by_id[subject]):
            reproductions.setdefault(subject, []).append(record)
    for record in view["records"]:
        if record["record_type"] != "EXPERIMENT":
            continue
        attempt = view["attempts"][record["record_id"]]
        if attempt["status"] != "RESEARCH_CANDIDATE":
            continue
        repros = reproductions.get(record["record_id"], [])
        if any(row["payload"]["result"] in {"REPRODUCED", "NOT_REPRODUCED"} for row in repros):
            continue
        if len(repros) > policy.inconclusive_retry_limit:
            continue
        candidates.append(record["record_id"])
    return sorted(candidates, key=lambda key: (-view["attempts"][key]["measurement"]["speedup"], key))[:policy.reproduction_limit]


def derive_eligible_actions(snapshot: ResearchSnapshot, policy: ResearchPolicy) -> list[dict[str, Any]]:
    policy.value()
    view = snapshot.value()
    records = view["records"]
    attempts = view["attempts"]
    tests_by_lead: dict[str, list[dict[str, Any]]] = {}
    for row in records:
        if row["record_type"] == "EXPERIMENT":
            for edge in row["parents"]:
                if edge["edge_type"] == "TESTS":
                    tests_by_lead.setdefault(edge["record_id"], []).append(row)
    if view.get("terminal", False) or any(row["record_type"] == "FINALIST_HANDOFF" for row in records):
        return [_action(view, policy, "STOP", [], "TERMINAL_GRAPH_NEW_RUN_REQUIRED")]
    actions = [_action(view, policy, "OPEN_EXPLORATION", [], "OPEN_BRANCH_AVAILABLE")]
    for row in records:
        key = row["record_id"]
        if row["record_type"] == "LEAD":
            tests = tests_by_lead.get(key, [])
            conclusive = [test for test in tests if attempts[test["record_id"]]["status"] != "INFRASTRUCTURE_FAILED"]
            if not conclusive and len(tests) <= policy.inconclusive_retry_limit:
                actions.append(_action(view, policy, "TEST_LEAD", [key], "NO_CONCLUSIVE_ATTEMPT"))
            if len(tests) < policy.max_branch_attempts:
                actions.append(_action(view, policy, "EXTEND_RECORD", [key], "SCOPED_NEW_VARIATION_REQUIRED"))
                actions.append(_action(view, policy, "REFUTE_RECORD", [key], "EXPLICIT_FALSIFICATION_AVAILABLE"))
        elif row["record_type"] == "EXPERIMENT" and attempts[key]["status"] in {"VALID_NOT_FASTER", "RESEARCH_CANDIDATE"}:
            actions.append(_action(view, policy, "EXTEND_RECORD", [key], "SLOWER_RESULTS_REMAIN_RESEARCHABLE"))
            actions.append(_action(view, policy, "REFUTE_RECORD", [key], "EXPLICIT_FALSIFICATION_AVAILABLE"))
    for key in reproduction_candidates(snapshot, policy):
        actions.append(_action(view, policy, "REPRODUCE_EXPERIMENT", [key], "NO_SUCCESSFUL_MATCHING_REPRODUCTION"))
    parents = [row["record_id"] for row in records if row["record_type"] == "EXPERIMENT"
               and attempts[row["record_id"]]["status"] in {"VALID_NOT_FASTER", "RESEARCH_CANDIDATE"}]
    # Graph v1 expresses composition through a LEAD, then an EXPERIMENT that
    # TESTS it. COMBINES directly on an EXPERIMENT is forbidden by its validator.
    done = {tuple(sorted(edge["record_id"] for edge in row["parents"] if edge["edge_type"] == "COMBINES"))
            for row in records if row["record_type"] == "LEAD" and tests_by_lead.get(row["record_id"])}
    count = 0
    # Bound pair enumeration before constructing combinations of a large graph.
    for pair in combinations(parents[:32], 2):
        if count >= policy.max_combinations:
            break
        if tuple(sorted(pair)) in done or attempts[pair[0]]["patch_digest"] == attempts[pair[1]]["patch_digest"]:
            continue
        actions.append(_action(view, policy, "COMBINE_LEADS", list(pair), "COMPOSITION_REQUIRES_NEW_EVALUATION"))
        count += 1
    return [action for action in actions if action["action"] in policy.action_cycle]


def select_action(snapshot: ResearchSnapshot, policy: ResearchPolicy, state: SelectionState,
                  *, requested_action: str | None = None, subject_ids: tuple[str, ...] = ()) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    policy.value()
    state.value()
    view = snapshot.value()
    require(type(subject_ids) is tuple and len(subject_ids) <= 2
            and all(type(key) is str for key in subject_ids) and len(set(subject_ids)) == len(subject_ids),
            "ACTION_INVALID", "Invalid action subjects")
    if state.remaining_tasks == 0:
        return _action(view, policy, "STOP", [], "BUDGET_EXHAUSTED"), []
    eligible = derive_eligible_actions(snapshot, policy)
    if requested_action is not None:
        require(type(requested_action) is str and requested_action in ACTION_CYCLE,
                "ACTION_INVALID", "Unsupported action")
        selected = [action for action in eligible if action["action"] == requested_action
                    and action["subject_ids"] == sorted(subject_ids)]
        require(len(selected) == 1, "ACTION_UNAVAILABLE", "Requested work is not currently eligible")
        return selected[0], []
    require(not subject_ids, "ACTION_INVALID", "Subjects require an explicit action")
    cycle = policy.action_cycle[state.cursor % len(policy.action_cycle):] + policy.action_cycle[:state.cursor % len(policy.action_cycle)]
    ordered = sorted(eligible, key=lambda item: (cycle.index(item["action"]) if item["action"] in cycle else -1,
                                                item["subject_ids"], item["work_key"]))
    if not ordered:
        return _action(view, policy, "STOP", [], "NO_ELIGIBLE_WORK"), []
    return ordered[0], ordered[1:policy.max_alternatives + 1]


def build_task(store: ResearchStore, *, as_of: dt.datetime, policy: ResearchPolicy = ResearchPolicy(),
               state: SelectionState = SelectionState(), mode: str = "PUBLIC",
               requested_action: str | None = None, subject_ids: tuple[str, ...] = (),
               limits: ContextLimits = ContextLimits()) -> dict[str, Any]:
    """Public library ingress: caller graphs and claimed results are not inputs."""
    snapshot = store.snapshot(as_of=as_of, mode=mode)
    selection, alternatives = select_action(snapshot, policy, state, requested_action=requested_action, subject_ids=subject_ids)
    packet = build_context_packet(snapshot, selection, policy_digest=policy.identity, limits=limits)
    decision = seal({"schema": DECISION_SCHEMA, "truth_label": "ADVISORY_NOT_A_VERDICT",
                     "authorized_view_digest": snapshot.identity, "policy_digest": policy.identity,
                     "packet_digest": packet["digest"], "selected": selection,
                     "alternatives": alternatives, "state": state.value()})
    task = {"schema": TASK_SCHEMA, "truth_label": "RESEARCH_TASK_NOT_A_VERDICT",
            "context": packet, "decision": decision}
    require(
        len(canonical_json_bytes(task)) <= MAX_TASK_BYTES,
        "TASK_TOO_LARGE",
        "Complete research task exceeds its retained-envelope limit",
    )
    return task


def verify_task(task: Any, store: ResearchStore, **trusted_inputs: Any) -> dict[str, Any]:
    """Recompute under caller-owned policy, not envelope-selected configuration."""
    expected = build_task(store, **trusted_inputs)
    try:
        same = canonical_json_bytes(task) == canonical_json_bytes(expected)
    except (TypeError, ValueError, RecursionError) as exc:
        raise ResearchError("TASK_STALE_OR_UNRETAINED", "Invalid task encoding") from exc
    require(same, "TASK_STALE_OR_UNRETAINED", "Task differs from current retained evidence and policy")
    return expected

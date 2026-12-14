"""Operator-only reservation journal; not a public claim or process launcher.

The caller must own the store, recipe pins and cleanup verifier. Never construct
these from participant JSON. Reservations account declared ceilings, not actual
model spending; the supervised adapter must enforce them at execution time.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import os
import re
import stat
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from .participation import ParticipationError, _transact_events
from .research_context import (
    ResearchError, ResearchStore, canonical_json_bytes, digest, exact_keys,
    parse_time, read_retained, require, utc,
)
from .research_policy import verify_task

WORK_SCHEMA = "provably.fast/research-work/v1"
TERMINAL = frozenset({"COMPLETED", "FAILED", "CANCELLED", "EXPIRED", "STALE"})
RESOURCES = frozenset({"tasks", "wall_seconds", "model_tokens"})


def _hex(value: Any) -> bool:
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _resources(value: Any) -> None:
    exact_keys(value, set(RESOURCES))
    require(all(type(count) is int and 0 <= count <= 10**9 for count in value.values()),
            "BUDGET_INVALID", "Resource ceilings must be bounded nonnegative integers")


def expected_attempt_id(run_id: str, work_id: str, patch_digest: str) -> str:
    """Derive the only attempt identity valid for one sealed work item.

    This prevents independently operated journals from preallocating the same
    attempt identifier and later consuming each other's retained outcome. The
    work identity already binds the verified task, run, recipe and reservation.
    """
    require(_hex(run_id) and _hex(work_id) and _hex(patch_digest),
            "OUTCOME_IDENTITY_INVALID", "Attempt derivation requires sealed identities")
    material = hashlib.sha256(
        b"provably.fast/research-attempt/v1\0"
        + run_id.encode("ascii")
        + work_id.encode("ascii")
        + patch_digest.encode("ascii")
    ).digest()[:16]
    return str(uuid.UUID(bytes=material, version=5))


@dataclass(frozen=True)
class RecipePin:
    """Named, exact-byte pins include dispatcher/adapter plus this core itself."""

    files: tuple[tuple[str, Path, str], ...]

    def identity(self) -> str:
        rows = []
        names: set[str] = set()
        for name, path, expected in self.files:
            require(type(name) is str and re.fullmatch(r"[a-z][a-z0-9_.-]{0,79}", name) is not None
                    and name not in names and _hex(expected), "RECIPE_INVALID", "Invalid recipe pin")
            names.add(name)
            actual = hashlib.sha256(read_retained(path)).hexdigest()
            require(actual == expected, "RECIPE_STALE", "Recipe implementation changed")
            rows.append({"name": name, "sha256": actual})
        require({"dispatcher", "adapter", "policy"} <= names,
                "RECIPE_INVALID", "Dispatcher, adapter and policy pins are required")
        # Include validators and durable-store helpers, not only the selector.
        # This deliberately invalidates a run on any library source change.
        for path in sorted(Path(__file__).resolve().parent.glob("*.py")):
            rows.append({"library_file": path.name, "sha256": hashlib.sha256(read_retained(path)).hexdigest()})
        return digest("provably.fast/research-recipe/v1", sorted(rows, key=canonical_json_bytes))


def _event_id(event: dict[str, Any]) -> str:
    return digest(WORK_SCHEMA, {**event, "event_id": ""})


def _validate_event(event: Any) -> None:
    exact_keys(event, {"schema", "event_id", "previous_event_id", "sequence", "run_id", "recipe_digest",
                       "budget", "work_id", "operation_id", "state", "at", "detail"})
    require(event["schema"] == WORK_SCHEMA and _hex(event["run_id"]) and _hex(event["recipe_digest"])
            and _hex(event["work_id"]) and _hex(event["operation_id"])
            and (event["previous_event_id"] is None or _hex(event["previous_event_id"]))
            and type(event["sequence"]) is int and event["sequence"] >= 0
            and type(event["state"]) is str and event["state"] in {"RESERVED", "RUNNING", *TERMINAL},
            "JOURNAL_INVALID", "Unknown journal identity, state or schema")
    _resources(event["budget"])
    parse_time(event["at"])
    require(type(event["detail"]) is dict and event["event_id"] == _event_id(event),
            "JOURNAL_INVALID", "Invalid journal event digest")


@dataclass(frozen=True)
class WorkJournal:
    path: Path
    run_id: str
    recipe: RecipePin
    expected_recipe_digest: str
    budget: dict[str, int]
    store: ResearchStore
    # This trusted integration hook must read retained supervisor evidence. It
    # returns its digest only after verifying this work's cleanup, never a bool
    # taken from a public request. No implementation is installed by default.
    cleanup_verifier: Callable[[dict[str, Any]], str] | None = None

    def _replay(self, events: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
        require(_hex(self.run_id) and _hex(self.expected_recipe_digest), "JOURNAL_INVALID", "Invalid run pin")
        _resources(self.budget)
        latest: dict[str, dict[str, Any]] = {}
        spent = {key: 0 for key in RESOURCES}
        operation_ids: set[str] = set()
        previous = None
        for index, event in enumerate(events):
            _validate_event(event)
            require(event["sequence"] == index and event["previous_event_id"] == previous
                    and event["run_id"] == self.run_id and event["recipe_digest"] == self.expected_recipe_digest
                    and canonical_json_bytes(event["budget"]) == canonical_json_bytes(self.budget)
                    and event["operation_id"] not in operation_ids,
                    "JOURNAL_INVALID", "Journal chain, run, recipe or budget mismatch")
            if index:
                require(parse_time(event["at"]) >= parse_time(events[index - 1]["at"]),
                        "TIME_INVALID", "Journal time regressed")
            operation_ids.add(event["operation_id"])
            previous = event["event_id"]
            key, state, detail = event["work_id"], event["state"], event["detail"]
            prior = latest.get(key)
            if state == "RESERVED":
                exact_keys(detail, {"task", "request", "expires_at"})
                _resources(detail["request"])
                require(prior is None and detail["request"]["tasks"] == 1
                        and detail["request"]["wall_seconds"] > 0
                        and not any(row["state"] in {"RESERVED", "RUNNING"} for row in latest.values()),
                        "JOURNAL_INVALID", "Duplicate reservation or occupied measurement slot")
                require(parse_time(detail["expires_at"]) > parse_time(event["at"]),
                        "TIME_INVALID", "Reservation expiry must follow admission")
                require(type(detail["task"]) is dict, "JOURNAL_INVALID", "Missing retained task")
                for resource in RESOURCES:
                    spent[resource] += detail["request"][resource]
                    require(spent[resource] <= self.budget[resource], "BUDGET_EXHAUSTED", "Run ceiling exceeded")
            elif state == "RUNNING":
                exact_keys(detail, {"patch_digest", "reservation_event_id", "attempt_id"})
                require(prior is not None and prior["state"] == "RESERVED" and _hex(detail["patch_digest"])
                        and detail["reservation_event_id"] == prior["event_id"],
                        "JOURNAL_INVALID", "Start must bind an existing reservation and patch")
                require(type(detail["attempt_id"]) is str and str(uuid.UUID(detail["attempt_id"])) == detail["attempt_id"],
                        "JOURNAL_INVALID", "Start requires a canonical preallocated attempt ID")
                require(parse_time(event["at"]) < parse_time(prior["detail"]["expires_at"]),
                        "LEASE_EXPIRED", "Start follows reservation expiry")
            else:
                exact_keys(detail, {"reason_code", "attempt", "cleanup_digest"})
                require(prior is not None and prior["state"] in {"RESERVED", "RUNNING"}
                        and type(detail["reason_code"]) is str
                        and re.fullmatch(r"[A-Z][A-Z0-9_]{0,79}", detail["reason_code"]) is not None,
                        "JOURNAL_INVALID", "Invalid terminal transition")
                if prior["state"] == "RUNNING":
                    require(_hex(detail["cleanup_digest"]), "CLEANUP_UNCONFIRMED", "Started work requires cleanup evidence")
                else:
                    require(detail["cleanup_digest"] is None and detail["attempt"] is None
                            and state in {"CANCELLED", "EXPIRED", "STALE"},
                            "JOURNAL_INVALID", "Unstarted work cannot acquire execution evidence")
                if state == "COMPLETED":
                    require(type(detail["attempt"]) is dict and _hex(detail["attempt"].get("record_digest")),
                            "OUTCOME_UNRETAINED", "Completion requires a retained attempt")
                if state == "EXPIRED":
                    require(prior["state"] == "RESERVED" and parse_time(event["at"]) >= parse_time(prior["detail"]["expires_at"]),
                            "TIME_INVALID", "Only an unstarted expired reservation may expire")
            latest[key] = event
        return latest

    def _transact(self, operation: Callable[[list[dict[str, Any]], dict[str, Any]], tuple[Any, Any]]) -> Any:
        def update(events):
            latest = self._replay(events)
            require(self.recipe.identity() == self.expected_recipe_digest,
                    "RECIPE_STALE", "Recipe no longer matches the pinned run")
            event, result = operation(events, latest)
            if event is not None:
                self._replay([*events, event])
            return event, result
        try:
            # The existing writer assumes an operator-owned parent directory.
            # Do not put this managed journal in participant-writable storage.
            metadata = self.path.parent.stat(follow_symlinks=False)
            require(stat.S_ISDIR(metadata.st_mode) and metadata.st_uid == os.geteuid()
                    and not metadata.st_mode & 0o077, "JOURNAL_INVALID", "Journal parent must be private and operator-owned")
            return _transact_events(self.path, _validate_event, update)
        except ResearchError:
            raise
        except (ParticipationError, OSError, ValueError, KeyError, TypeError) as exc:
            raise ResearchError("JOURNAL_INVALID", "Work journal unavailable or invalid") from exc

    def _event(self, events, work_id, operation_id, state, at, detail):
        event = {"schema": WORK_SCHEMA, "event_id": "", "previous_event_id": events[-1]["event_id"] if events else None,
                 "sequence": len(events), "run_id": self.run_id, "recipe_digest": self.expected_recipe_digest,
                 "budget": self.budget, "work_id": work_id, "operation_id": operation_id, "state": state,
                 "at": utc(at).isoformat().replace("+00:00", "Z"), "detail": detail}
        return {**event, "event_id": _event_id(event)}

    def reserve(self, task: Any, *, request: dict[str, int], idempotency_key: str,
                expires_at: dt.datetime, as_of: dt.datetime, **trusted_inputs: Any) -> dict[str, Any]:
        """Reserve one slot. A returned reservation is not permission to spawn."""
        require(type(idempotency_key) is str and 1 <= len(idempotency_key) <= 128,
                "IDEMPOTENCY_INVALID", "Invalid request key")
        _resources(request)
        operation_id = digest("research-reserve/v1", {"run": self.run_id, "key": idempotency_key})
        detail = {"task": task, "request": request, "expires_at": utc(expires_at).isoformat().replace("+00:00", "Z")}

        def operation(events, latest):
            prior = next((row for row in events if row["operation_id"] == operation_id), None)
            if prior is not None:
                require(canonical_json_bytes(prior["detail"]) == canonical_json_bytes(detail),
                        "IDEMPOTENCY_CONFLICT", "Request key was already used for different work")
                return None, prior
            current = verify_task(task, self.store, as_of=as_of, **trusted_inputs)
            require(current["decision"]["selected"]["action"] != "STOP", "ACTION_UNAVAILABLE", "Cannot reserve a stop decision")
            require(not any(row["state"] in {"RESERVED", "RUNNING"} for row in latest.values()),
                    "SLOT_BUSY", "Reserved or unreconciled started work occupies this run's slot")
            work_id = digest("research-reservation/v1", {"run": self.run_id, "recipe": self.expected_recipe_digest,
                "work": current["decision"]["selected"]["work_key"], "operation": operation_id})
            event = self._event(events, work_id, operation_id, "RESERVED", as_of, detail)
            return event, event
        return self._transact(operation)

    def start(self, work_id: str, *, patch_digest: str, attempt_id: str,
              as_of: dt.datetime, **trusted_inputs: Any) -> dict[str, Any]:
        """Durably mark dispatch first. A retry never receives dispatch permission.

        A crash after this event but before spawn is deliberately ambiguous. The
        operator must reconcile it; automatic retry could launch the work twice.
        """
        def operation(events, latest):
            row = latest.get(work_id)
            require(row is not None, "WORK_UNAVAILABLE", "Unknown work")
            require(
                attempt_id == expected_attempt_id(self.run_id, work_id, patch_digest),
                "OUTCOME_IDENTITY_INVALID",
                "Attempt ID is not derived from this run, work and patch",
            )
            if row["state"] == "RUNNING":
                require(row["detail"]["patch_digest"] == patch_digest and row["detail"]["attempt_id"] == attempt_id,
                        "IDEMPOTENCY_CONFLICT", "Start patch or attempt changed")
                return None, {"event": row, "dispatch_permitted": False}
            require(row["state"] == "RESERVED", "WORK_TERMINAL", "Work is not reserved")
            require(utc(as_of) < parse_time(row["detail"]["expires_at"]), "LEASE_EXPIRED", "Reservation expired before start")
            verify_task(row["detail"]["task"], self.store, as_of=as_of, **trusted_inputs)
            require(self.store.resolve_attempt(attempt_id) is None and not any(
                item["state"] == "RUNNING" and item["detail"]["attempt_id"] == attempt_id for item in events),
                "OUTCOME_UNRETAINED", "Attempt ID already existed before this dispatch")
            event = self._event(events, work_id, digest("research-start/v1", work_id), "RUNNING", as_of,
                                {"patch_digest": patch_digest, "reservation_event_id": row["event_id"], "attempt_id": attempt_id})
            return event, {"event": event, "dispatch_permitted": True}
        return self._transact(operation)

    def finish(self, work_id: str, *, state: str, reason_code: str, as_of: dt.datetime,
               attempt_id: str | None = None) -> dict[str, Any]:
        """Resolve retained outcomes, not an agent's textual 'done'. No signals."""
        require(type(state) is str and state in TERMINAL, "ACTION_INVALID", "Unknown terminal state")

        def operation(events, latest):
            prior = latest.get(work_id)
            require(prior is not None, "WORK_UNAVAILABLE", "Unknown work")
            if prior["state"] in TERMINAL:
                previous_attempt = prior["detail"]["attempt"]
                previous_attempt_id = (
                    previous_attempt["attempt_id"] if previous_attempt else None
                )
                require(prior["state"] == state and prior["detail"]["reason_code"] == reason_code
                        and (attempt_id is None or previous_attempt_id == attempt_id),
                        "IDEMPOTENCY_CONFLICT", "Terminal outcome differs from retained outcome")
                return None, prior
            attempt = None
            if prior["state"] == "RUNNING":
                sealed_attempt_id = prior["detail"]["attempt_id"]
                require(attempt_id is None or attempt_id == sealed_attempt_id,
                        "OUTCOME_UNRETAINED", "Attempt ID differs from dispatch")
                retained = self.store.resolve_attempt(sealed_attempt_id)
                if retained is not None:
                    require(retained["patch_digest"] == prior["detail"]["patch_digest"]
                            and parse_time(prior["at"]) <= parse_time(retained["created_at"]) <= utc(as_of),
                            "OUTCOME_UNRETAINED", "Outcome is not one retained, patch-bound attempt")
                    attempt = {name: retained[name] for name in (
                        "attempt_id", "record_digest", "patch_digest", "status", "reason_code", "evidence_class")}
                    expected_state = "FAILED" if attempt["status"] == "INFRASTRUCTURE_FAILED" else "COMPLETED"
                    require(state == expected_state, "OUTCOME_UNRETAINED", "Outcome state contradicts retained attempt")
            elif attempt_id is not None:
                require(False, "OUTCOME_UNRETAINED", "Unstarted work cannot have an attempt")
            if state == "COMPLETED":
                require(attempt is not None, "OUTCOME_UNRETAINED", "Completion requires a retained attempt")
            cleanup = None
            if prior["state"] == "RUNNING":
                require(self.cleanup_verifier is not None, "CLEANUP_UNCONFIRMED", "No retained-cleanup verifier configured")
                try:
                    cleanup = self.cleanup_verifier(prior)
                except Exception as exc:
                    raise ResearchError("CLEANUP_UNCONFIRMED", "Retained cleanup verification failed") from exc
                require(_hex(cleanup), "CLEANUP_UNCONFIRMED", "Cleanup could not be established")
            event = self._event(events, work_id, digest("research-finish/v1", work_id), state, as_of,
                                {"reason_code": reason_code, "attempt": attempt, "cleanup_digest": cleanup})
            return event, event
        return self._transact(operation)

    def status(self) -> dict[str, Any]:
        def operation(events, latest):
            return None, {"schema": "provably.fast/research-work-status/v1", "run_id": self.run_id,
                "latest": latest, "reserved_tasks": sum(row["state"] == "RESERVED" for row in events),
                "slot_blocked": any(row["state"] in {"RESERVED", "RUNNING"} for row in latest.values()),
                "accounting": "DECLARED_CEILINGS_CHARGED_NO_AUTOMATIC_REFUNDS"}
        return self._transact(operation)

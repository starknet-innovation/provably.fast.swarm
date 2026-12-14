"""Public bridge from the BYO-agent CLI to the agent research core.

This module is the single place where the participant-facing ``./pvfast``
surface meets the research core (``research_context``/``research_policy``).
The boundary rules it enforces:

- Every operator-owned input (campaign pin, graph/results/artifacts paths,
  lesson-catalogue pin, host-scope pin, policy) is resolved from the
  repository's retained artifacts and the participant context's *validated*
  campaign digest. A participant can select an action, a view mode, or an
  advisory cursor; they can never supply a store path, a pin, a snapshot, or
  policy values.
- Tasks are always built and verified through ``ResearchStore`` /
  ``build_task`` / ``verify_task``. Manually constructed snapshots are never
  accepted as authority.
- Calls are read-only with respect to scheduling: no cursor is advanced, no
  lease is taken, no reservation is made. ``SelectionState`` is advisory
  caller input only.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import stat
from pathlib import Path
from typing import Any

from .devex import DevexError, discovery_root, load_context
from .research_context import (
    canonical_json_bytes,
    decode,
    ResearchError,
    ResearchStore,
    packet_markdown,
)
from .research_policy import (
    ResearchPolicy,
    SelectionState,
    build_task,
    verify_task,
)

TASK_V3_SCHEMA = "provably.fast/agent-task/v3"
POLICY_SCHEMA = "provably.fast/research-policy/v1"
LESSON_CATALOGUE_SCHEMA = "provably.fast/lesson-scopes/v1"
HOST_SCOPE_SCHEMA = "provably.fast/research-host-scope/v1"
# Operator-owned pin manifest: a committed JSON file that names the retained
# lesson catalogue and host observation and pins their digests. Participants
# read through it; they never supply these values.
RESEARCH_CORE_PINS_PATH = "artifacts/public/research-core-pins.json"
PINS_SCHEMA = "provably.fast/research-core-pins/v1"
SUPPORTED_ACTIONS = frozenset({
    "OPEN_EXPLORATION", "TEST_LEAD", "REFUTE_RECORD", "EXTEND_RECORD",
    "COMBINE_LEADS", "REPRODUCE_EXPERIMENT",
})
SUPPORTED_MODES = frozenset({"PUBLIC", "BLIND"})


def _wrap(reason: str) -> str:
    return f"RESEARCH_{reason}"


MAX_PINS_BYTES = 64 * 1024


def _read_bounded_json(root: Path, relative: str, limit: int, reason: str) -> Any:
    """Read canonical JSON beneath an evaluator-selected, no-follow root.

    Platform aliases above ``root`` (for example macOS ``/var``) are outside
    the participant-controlled boundary. The root itself and every component
    below it are opened with ``O_NOFOLLOW``; parsing uses only the opened file
    descriptor, so replacing the pathname after open cannot replace the bytes.
    """
    parts = Path(relative).parts
    if not parts or Path(relative).is_absolute() or any(part in {"", ".", ".."} for part in parts):
        raise DevexError(reason, "pin manifest path is not a safe relative path")
    parent_descriptor = -1
    file_descriptor = -1
    try:
        parent_descriptor = os.open(
            root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        )
        for part in parts[:-1]:
            child = os.open(
                part,
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                dir_fd=parent_descriptor,
            )
            os.close(parent_descriptor)
            parent_descriptor = child
        file_descriptor = os.open(
            parts[-1],
            os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
            dir_fd=parent_descriptor,
        )
        before = os.fstat(file_descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise DevexError(reason, f"{parts[-1]} must be a regular file")
        if before.st_size > limit:
            raise DevexError(reason, f"{parts[-1]} exceeds its byte limit")
        chunks: list[bytes] = []
        remaining = limit + 1
        while remaining:
            chunk = os.read(file_descriptor, min(65_536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
        if len(raw) > limit:
            raise DevexError(reason, f"{parts[-1]} exceeds its byte limit")
        after = os.fstat(file_descriptor)
        if (
            (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino)
            or after.st_size != len(raw)
            or before.st_mtime_ns != after.st_mtime_ns
        ):
            raise DevexError(reason, f"{parts[-1]} changed while it was read")
    except DevexError:
        raise
    except OSError as exc:
        raise DevexError(reason, f"cannot read {parts[-1]}: {exc}") from exc
    finally:
        if file_descriptor >= 0:
            os.close(file_descriptor)
        if parent_descriptor >= 0:
            os.close(parent_descriptor)
    try:
        raw.decode("ascii")
        value = decode(raw)
    except (UnicodeError, ResearchError) as exc:
        raise DevexError(reason, f"{parts[-1]} is not valid JSON") from exc
    if raw != canonical_json_bytes(value):
        raise DevexError(reason, f"{parts[-1]} is not canonical JSON")
    return value


def load_core_pins(lab_root: Path | None = None) -> dict[str, Any] | None:
    """Load the operator-owned pin manifest, or None when absent.

    A missing manifest means the repository pins no lesson catalogue and no
    host observation: the store is built with both optional inputs unset and
    every MEMORY_CAPSULE reports UNKNOWN_SCOPE. Unknown pins fail closed in
    the store, never here. Entries are type-checked before any set/path
    operation; paths are contained structurally (Path.relative_to), not by
    string prefix.
    """
    root = lab_root if lab_root is not None else discovery_root()
    pins_path = root / RESEARCH_CORE_PINS_PATH
    try:
        pins_path.lstat()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise DevexError(
            "RESEARCH_CORE_PINS_INVALID", "cannot inspect pin manifest"
        ) from exc
    value = _read_bounded_json(
        root,
        RESEARCH_CORE_PINS_PATH,
        MAX_PINS_BYTES,
        "RESEARCH_CORE_PINS_INVALID",
    )
    if not isinstance(value, dict) or set(value) != {"schema", "lesson_catalogue", "host_scope"}:
        raise DevexError("RESEARCH_CORE_PINS_INVALID", "pin manifest has unexpected keys")
    if not isinstance(value["schema"], str) or value["schema"] != PINS_SCHEMA:
        raise DevexError("RESEARCH_CORE_PINS_INVALID", "unsupported pin manifest schema")
    for key in ("lesson_catalogue", "host_scope"):
        entry = value[key]
        if entry is None:
            continue
        if (not isinstance(entry, dict) or set(entry) != {"path", "sha256"}
                or not isinstance(entry["path"], str)
                or not isinstance(entry["sha256"], str)):
            raise DevexError(
                "RESEARCH_CORE_PINS_INVALID",
                f"{key} pin must be null or name a string path and sha256",
            )
    return value


def build_research_store(context_path: Path, *, lab_root: Path | None = None) -> ResearchStore:
    """Construct the operator-pinned store for this participant context.

    Store paths come from the same validated context the v2 graph view uses;
    the campaign digest pin comes from the context (which load_context has
    already revalidated against the retained campaign file). Lesson and host
    pins come exclusively from the committed pin manifest.
    """
    root = lab_root if lab_root is not None else discovery_root()
    context, _campaign = load_context(context_path)
    pins = load_core_pins(root)

    def context_path(key: str, *, directory: bool = False) -> Path:
        relative = Path(context[key])
        candidate = root / relative
        current = root.resolve(strict=True)
        for part in relative.parts:
            current = current / part
            if current.is_symlink():
                raise DevexError(
                    "RESEARCH_CONTEXT_PATH_INVALID",
                    f"context {key} path contains a symbolic link",
                )
        try:
            resolved = candidate.resolve(strict=True)
            resolved.relative_to(root.resolve(strict=True))
        except (OSError, ValueError) as exc:
            raise DevexError(
                "RESEARCH_CONTEXT_PATH_INVALID",
                f"context {key} path escapes or is unavailable",
            ) from exc
        valid_type = resolved.is_dir() if directory else resolved.is_file()
        if not valid_type:
            raise DevexError(
                "RESEARCH_CONTEXT_PATH_INVALID",
                f"context {key} path has the wrong type",
            )
        return resolved

    def resolve(pin_key: str) -> tuple[Path | None, str | None]:
        if pins is None or pins[pin_key] is None:
            return None, None
        entry = pins[pin_key]
        candidate = (root / entry["path"]).resolve(strict=True)
        root_resolved = root.resolve(strict=True)
        # Structural containment: the resolved pin must be a descendant of
        # the discovery root (relative_to raises when it is not). Symlinked
        # escapes and absolute-path tricks both land here.
        try:
            candidate.relative_to(root_resolved)
        except ValueError as exc:
            raise DevexError(
                "RESEARCH_CORE_PINS_INVALID", f"{pin_key} pin escapes the repository"
            ) from exc
        return candidate, entry["sha256"]

    scopes_path, scopes_digest = resolve("lesson_catalogue")
    host_path, host_digest = resolve("host_scope")
    return ResearchStore(
        campaign_path=context_path("campaign"),
        graph_path=context_path("graph"),
        results_path=context_path("results"),
        artifacts_root=context_path("artifacts", directory=True),
        expected_campaign_digest=context["campaign_digest"],
        scopes_path=scopes_path,
        expected_scopes_digest=scopes_digest,
        host_scope_path=host_path,
        expected_host_scope_digest=host_digest,
    )


def load_policy(policy_path: Path | None) -> ResearchPolicy:
    """Load an advisory policy document, or the default bounded policy.

    This path is participant-selected *advisory* configuration for BYO use:
    it changes task ordering and context emphasis only, is sealed into the
    decision as its digest, and never stands in for an operator-approved
    managed policy; the managed recipe pins its own policy through
    RecipePin. Bounds are validated by the core; nothing here can exceed
    them.
    """
    if policy_path is None:
        return ResearchPolicy()
    value = _read_bounded_json(
        policy_path.parent,
        policy_path.name,
        MAX_PINS_BYTES,
        "RESEARCH_POLICY_INVALID",
    )
    try:
        return ResearchPolicy.from_json(value)
    except ResearchError as exc:
        raise DevexError(_wrap(exc.reason_code), str(exc)) from exc


def research_core_task(
    context_path: Path,
    *,
    mode: str = "PUBLIC",
    policy_path: Path | None = None,
    requested_action: str | None = None,
    subject_ids: tuple[str, ...] = (),
    cursor: int = 0,
    remaining_tasks: int | None = None,
    lab_root: Path | None = None,
) -> dict[str, Any]:
    """Build an agent-task v3 envelope through the real store ingress."""
    if mode not in SUPPORTED_MODES:
        raise DevexError("RESEARCH_MODE_INVALID", f"unsupported view mode: {mode}")
    if requested_action is not None and requested_action not in SUPPORTED_ACTIONS:
        raise DevexError(
            "RESEARCH_ACTION_INVALID",
            f"unsupported action: {requested_action}",
            next_action="Run ./pvfast next --task-version 3 without --action to see eligible work",
        )
    store = build_research_store(context_path, lab_root=lab_root)
    policy = load_policy(policy_path)
    state = SelectionState(cursor=cursor, remaining_tasks=remaining_tasks)
    try:
        return build_task(
            store,
            as_of=dt.datetime.now(dt.timezone.utc),
            policy=policy,
            state=state,
            mode=mode,
            requested_action=requested_action,
            subject_ids=subject_ids,
        )
    except ResearchError as exc:
        raise DevexError(_wrap(exc.reason_code), str(exc)) from exc


def research_core_verify(
    context_path: Path,
    task: Any,
    *,
    mode: str = "PUBLIC",
    policy_path: Path | None = None,
    requested_action: str | None = None,
    subject_ids: tuple[str, ...] = (),
    cursor: int = 0,
    remaining_tasks: int | None = None,
    lab_root: Path | None = None,
) -> dict[str, Any]:
    """Rebuild a task from retained inputs; a forgery cannot authorize itself."""
    store = build_research_store(context_path, lab_root=lab_root)
    policy = load_policy(policy_path)
    state = SelectionState(cursor=cursor, remaining_tasks=remaining_tasks)
    try:
        return verify_task(
            task,
            store,
            as_of=dt.datetime.now(dt.timezone.utc),
            policy=policy,
            state=state,
            mode=mode,
            requested_action=requested_action,
            subject_ids=subject_ids,
        )
    except ResearchError as exc:
        raise DevexError(_wrap(exc.reason_code), str(exc)) from exc


def task_v3_markdown(task: dict[str, Any]) -> str:
    """Human export of a v3 envelope: context packet plus decision summary."""
    if not isinstance(task, dict) or task.get("schema") != TASK_V3_SCHEMA:
        raise DevexError("RESEARCH_TASK_INVALID", "not an agent-task v3 envelope")
    packet = task["context"]
    decision = task["decision"]
    selected = decision["selected"]
    lines = [
        "# " + (packet.get("question") or "Research task"),
        "",
        "**Status:** research task, not an evaluator verdict  ",
        f"**Campaign:** `{packet['campaign_id']}`  ",
        f"**Action:** `{selected['action']}`  ",
        f"**Mode:** `{packet['mode']}`  ",
        f"**Reason code:** `{selected['reason_code']}`",
        "",
        packet_markdown(packet),
        "",
        "## Decision (advisory)",
        "",
        "```json",
        json.dumps(decision, indent=2, sort_keys=True),
        "```",
        "",
        "This decision is an ordering rule, not evidence of significance, and",
        "not a resource reservation. No credential, secret, or private record",
        "is included.",
    ]
    return "\n".join(lines)

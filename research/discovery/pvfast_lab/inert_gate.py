"""Internal issue #99 tier 1: the inert-candidate gate.

A cheap, static, pre-benchmark tier that can **kill** a candidate but never
confirm one. Only a zero-byte or all-whitespace submission is provably empty
without parsing the target language; every unified diff proceeds to the real
source and correctness gates.

Equivalence model (deliberately conservative, per target file):

* ``INERT_PATCH_EMPTY``: the patch is empty or contains nothing besides
  whitespace/newlines.
Whitespace, comments, and line order can be semantic in Rust strings, macros,
and generated syntax. The legacy whitespace/self-canceling reason constants
remain recognized for historical result validation, but this classifier no
longer emits them.

Malformed or non-unified input is classified ACTIVE: the inert gate defers
everything it does not understand to the existing patch-apply and
edit-surface gates.
"""
from __future__ import annotations

from typing import Any

INERT_GATE_SCHEMA = "provably.fast/inert-candidate-gate/v1"

ACTIVE = "ACTIVE"
INERT_PATCH_EMPTY = "INERT_PATCH_EMPTY"
INERT_PATCH_WHITESPACE_ONLY = "INERT_PATCH_WHITESPACE_ONLY"
INERT_PATCH_SELF_CANCELING = "INERT_PATCH_SELF_CANCELING"

_REASONS = {
    INERT_PATCH_EMPTY: "INERT_PATCH_EMPTY",
    INERT_PATCH_WHITESPACE_ONLY: "INERT_PATCH_WHITESPACE_ONLY",
    INERT_PATCH_SELF_CANCELING: "INERT_PATCH_SELF_CANCELING",
}


def _parse_unified_diff(patch: bytes) -> list[dict[str, list[str]]] | None:
    """Minimal unified-diff reader; None when the input is not a unified diff.

    Groups changed lines per target file (the ``+++`` header) so equivalence
    is never compared across files.
    """
    try:
        text = patch.decode("utf-8")
    except UnicodeDecodeError:
        return None
    files: list[dict[str, list[str]]] = []
    current: dict[str, list[str]] | None = None
    saw_hunk = False
    for raw in text.splitlines():
        if raw.startswith(("diff --git ", "index ", "--- ", "old mode",
                           "new mode", "similarity index", "rename ")):
            continue
        if raw.startswith("+++ "):
            if current is not None:
                files.append(current)
            current = {"path": _target(raw), "removed": [], "added": []}
            continue
        if raw.startswith("@@"):
            saw_hunk = True
            continue
        if current is None:
            if raw.startswith(("+", "-")):
                return None  # changed lines outside any file header
            continue
        if raw.startswith("+"):
            current["added"].append(raw[1:])
        elif raw.startswith("-"):
            current["removed"].append(raw[1:])
        # context lines and "\ No newline" carry no change payload
    if current is not None:
        files.append(current)
    if not saw_hunk:
        return None
    return files


def _target(plus_header: str) -> str:
    value = plus_header[4:].split("\t")[0].strip()
    return value[2:] if value.startswith("b/") else value


def _classify_files(files: list[dict[str, list[str]]]) -> str:
    """Any syntactically meaningful diff is uncertain and must proceed."""
    del files
    return ACTIVE


def classify_candidate_patch(patch: bytes) -> dict[str, Any]:
    """Classify a candidate patch; deterministic, pure, never raises."""
    if not patch or not patch.strip():
        verdict = INERT_PATCH_EMPTY
    else:
        parsed = _parse_unified_diff(patch)
        verdict = ACTIVE if parsed is None else _classify_files(parsed)
    return {
        "schema": INERT_GATE_SCHEMA,
        "truth_label": "STATIC_PRESCREEN_NOT_A_VERDICT",
        "verdict": verdict,
        "patch_sha256": __import__("hashlib").sha256(patch).hexdigest(),
    }


def inert_gate_reason(classification: dict[str, Any]) -> str | None:
    """The REJECTED reason for an inert patch, or None when ACTIVE."""
    verdict = classification.get("verdict")
    return _REASONS.get(verdict) if isinstance(verdict, str) else None


def gate_entry(classification: dict[str, Any]) -> dict[str, Any] | None:
    """The retained gates row for a refused candidate, or None when ACTIVE."""
    reason = inert_gate_reason(classification)
    if reason is None:
        return None
    return {"name": "inert-candidate", "outcome": "rejected", "detail": reason}

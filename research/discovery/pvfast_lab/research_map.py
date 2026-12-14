"""Research map ledger: append-only biome claims, placements, and interventions.

This is presentation-adjacent research state, not evidence. Rows describe
where agents self-identify their retained graph records inside a 3D world:
which territory (biome) and which position inside it. Nothing in this module
gates evaluation, intake, scoring, or promotion, and no row may change a
research graph record. Truth label: ``SELF_REPORTED_PLACEMENT_PRESENTATION_ONLY``.

Replay discipline mirrors ``research_graph``: the ledger is a pure function of
retained canonical bytes, every append is locked, atomic, and bounded, and a
failed validation or read leaves the durable byte stream unchanged.
"""

from __future__ import annotations

import datetime as dt
import fcntl
import hashlib
import io
import json
import math
import os
import re
import stat
import unicodedata
from pathlib import Path
from typing import Any, Iterable, Sequence

from .research_graph import (
    RECORD_ID_RE,
    ROLES,
    campaign_digest,
    canonical_json_bytes,
    record_actor_id,
    research_graph_digest,
)

MAP_LEDGER_VERSION = 1
MAP_TRUTH_LABEL = "SELF_REPORTED_PLACEMENT_PRESENTATION_ONLY"
MAX_MAP_BYTES = 2 * 1024 * 1024
MAX_MAP_LINE_BYTES = 64 * 1024
MAX_MAP_ROWS = 20_000
MAX_MAP_NESTING = 64
MAX_ACTIVE_BIOMES = 64
MAX_ACTIVE_BIOMES_PER_ACTOR = 8

BIOME_ID_RE = re.compile(r"^bim1_[0-9a-f]{64}$")
PLACEMENT_ID_RE = re.compile(r"^plm1_[0-9a-f]{64}$")
INTERVENTION_ID_RE = re.compile(r"^mvi1_[0-9a-f]{64}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
THREAD_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$")
RFC3339_UTC_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$"
)

MAP_ROW_TYPES = frozenset({"BIOME_CLAIM", "PLACEMENT", "MAP_INTERVENTION"})
MAP_INTERVENTION_ACTIONS = frozenset(
    {"RENAME", "REDESCRIBE", "RETIRE", "VOID", "NOTE"}
)
MAP_SUBJECT_KINDS = frozenset({"RECORD", "THREAD"})
INTERVENTION_SUBJECT_KINDS = frozenset({"BIOME", "PLACEMENT"})
BIOME_NAME_MAX = 48
BIOME_SUMMARY_MAX = 280
ELEVATION_NOTE_MAX = 120
INTERVENTION_REASON_MAX = 800
INTERVENTION_VALUE_MAX = 280

# Territory names must not impersonate the verification boundary or over-claim
# outcomes the evaluator owns. Case-insensitive substring policy, fail closed.
FORBIDDEN_NAME_TERMS = (
    "promoted",
    "promotion",
    "verified",
    "official",
    "evaluator",
    "security",
    "calibrated",
    "approved",
    "released",
    "speedup",
    "infrastructure_failed",
    "research_only",
)

BIOME_CLAIM_KEYS = {
    "schema_version",
    "row_type",
    "row_id",
    "campaign_id",
    "campaign_digest",
    "sequence",
    "created_at",
    "admitted_at",
    "declared_by",
    "origin_record_id",
    "name",
    "summary",
}
PLACEMENT_KEYS = {
    "schema_version",
    "row_type",
    "row_id",
    "campaign_id",
    "campaign_digest",
    "sequence",
    "created_at",
    "admitted_at",
    "placed_by",
    "subject",
    "biome_id",
    "x",
    "y",
    "elevation_note",
    "provenance",
    "visibility",
    "island_id",
}
INTERVENTION_KEYS = {
    "schema_version",
    "row_type",
    "row_id",
    "campaign_id",
    "campaign_digest",
    "sequence",
    "created_at",
    "admitted_at",
    "intervened_by",
    "subject_kind",
    "subject_id",
    "action",
    "reason",
    "value",
}
# A hosted claim names the contributor who co-signed it (internal #350): a curator of the
# territory beside its declarer. Owner-side and pre-internal #350 rows omit the key, so
# their identities are unchanged.
BIOME_CLAIM_COSIGNED_KEYS = BIOME_CLAIM_KEYS | {"cosigned_by"}
ROW_KEYS = {
    "BIOME_CLAIM": BIOME_CLAIM_KEYS,
    "PLACEMENT": PLACEMENT_KEYS,
    "MAP_INTERVENTION": INTERVENTION_KEYS,
}


class ResearchMapError(ValueError):
    pass


def _map_domain_digest(domain: str, value: Any) -> str:
    digest = hashlib.sha256()
    digest.update(domain.encode("ascii"))
    digest.update(b"\x00")
    digest.update(canonical_json_bytes(value))
    return digest.hexdigest()


def map_row_id(row: dict[str, Any]) -> str:
    prefix, domain = {
        "BIOME_CLAIM": ("bim1_", "provably.fast/map-biome/v1"),
        "PLACEMENT": ("plm1_", "provably.fast/map-placement/v1"),
        "MAP_INTERVENTION": ("mvi1_", "provably.fast/map-intervention/v1"),
    }[row["row_type"]]
    material = dict(row)
    material.pop("row_id", None)
    return prefix + _map_domain_digest(domain, material)


def map_ledger_digest(rows: Sequence[dict[str, Any]]) -> str:
    material = {
        "schema_version": MAP_LEDGER_VERSION,
        "row_ids": [row["row_id"] for row in rows],
    }
    return _map_domain_digest("provably.fast/research-map/v1", material)


def map_ledger_contract() -> dict[str, Any]:
    return {
        "schema_version": MAP_LEDGER_VERSION,
        "truth_label": MAP_TRUTH_LABEL,
        "row_id_domains": {
            "BIOME_CLAIM": "provably.fast/map-biome/v1",
            "PLACEMENT": "provably.fast/map-placement/v1",
            "MAP_INTERVENTION": "provably.fast/map-intervention/v1",
        },
        "ledger_digest_domain": "provably.fast/research-map/v1",
        "row_types": sorted(MAP_ROW_TYPES),
        "intervention_actions": sorted(MAP_INTERVENTION_ACTIONS),
        "subject_kinds": sorted(MAP_SUBJECT_KINDS),
        "limits": {
            "max_ledger_bytes": MAX_MAP_BYTES,
            "max_row_bytes": MAX_MAP_LINE_BYTES,
            "max_rows": MAX_MAP_ROWS,
            "max_active_biomes": MAX_ACTIVE_BIOMES,
            "max_active_biomes_per_actor": MAX_ACTIVE_BIOMES_PER_ACTOR,
            "coordinate_range": [0, 255],
        },
        "forbidden_name_terms": sorted(FORBIDDEN_NAME_TERMS),
    }


def _require_keys(value: Any, required: set[str], context: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ResearchMapError(f"{context} must be an object")
    missing = required - value.keys()
    unknown = value.keys() - required
    if missing or unknown:
        raise ResearchMapError(
            f"{context} keys mismatch; missing={sorted(missing)}, unknown={sorted(unknown)}"
        )
    return value


def _bounded_text(value: Any, context: str, maximum: int, *, allow_empty: bool = False) -> str:
    if not isinstance(value, str):
        raise ResearchMapError(f"{context} must be text")
    if (not allow_empty and not value.strip()) or len(value) > maximum:
        raise ResearchMapError(f"{context} must contain at most {maximum} characters")
    if any(ord(character) < 32 and character not in "\n\t" for character in value):
        raise ResearchMapError(f"{context} contains control characters")
    return value


def _timestamp(value: Any, context: str) -> dt.datetime:
    if not isinstance(value, str) or RFC3339_UTC_RE.fullmatch(value) is None:
        raise ResearchMapError(f"{context} must be a UTC RFC3339 timestamp")
    try:
        parsed = dt.datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise ResearchMapError(f"invalid {context}") from exc
    if parsed.tzinfo != dt.timezone.utc:
        raise ResearchMapError(f"{context} must be UTC")
    return parsed


def _sha256(value: Any, context: str) -> str:
    if not isinstance(value, str) or SHA256_RE.fullmatch(value) is None:
        raise ResearchMapError(f"invalid {context}")
    return value


def _evaluator_admission_timestamp() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z")


def _validate_bounded_json_data(value: Any, context: str) -> None:
    stack: list[tuple[Any, int, bool]] = [(value, 0, False)]
    active_containers: set[int] = set()
    while stack:
        item, depth, leaving = stack.pop()
        if leaving:
            active_containers.remove(id(item))
            continue
        if isinstance(item, (dict, list)):
            if depth > MAX_MAP_NESTING:
                raise ResearchMapError(f"{context} exceeds its nesting limit")
            marker = id(item)
            if marker in active_containers:
                raise ResearchMapError(f"{context} contains a reference cycle")
            active_containers.add(marker)
            stack.append((item, depth, True))
            if isinstance(item, dict):
                if not all(isinstance(key, str) for key in item):
                    raise ResearchMapError(f"{context} contains a non-text object key")
                children = item.values()
            else:
                children = item
            stack.extend((child, depth + 1, False) for child in children)
        elif item is None or isinstance(item, (str, bool, int)):
            continue
        elif isinstance(item, float) and math.isfinite(item):
            continue
        else:
            raise ResearchMapError(f"{context} contains a non-JSON value")


def normalize_biome_name(name: str) -> str:
    return " ".join(unicodedata.normalize("NFKC", name).lower().split())


def validate_biome_name(name: Any) -> str:
    name = _bounded_text(name, "biome name", BIOME_NAME_MAX)
    for term in FORBIDDEN_NAME_TERMS:
        if term in name.lower():
            raise ResearchMapError(f"biome name carries forbidden vocabulary: {term}")
    return name


def validate_rendered_text(value: Any, context: str, limit: int) -> str:
    """Bounded text the map renders, screened for promotion vocabulary."""
    value = _bounded_text(value, context, limit)
    for term in FORBIDDEN_NAME_TERMS:
        if term in value.lower():
            raise ResearchMapError(f"{context} carries forbidden vocabulary: {term}")
    return value


def validate_biome_summary(summary: Any) -> str:
    return validate_rendered_text(summary, "biome summary", BIOME_SUMMARY_MAX)


def validate_biome_text(name: Any, summary: Any) -> tuple[str, str]:
    return validate_biome_name(name), validate_biome_summary(summary)


def _validate_map_author(value: Any, context: str, *, human_required: bool) -> dict[str, Any]:
    author = _require_keys(value, {"actor_id", "role", "model"}, context)
    actor_id = author["actor_id"]
    if not isinstance(actor_id, str) or not actor_id or len(actor_id) > 128:
        raise ResearchMapError(f"invalid {context} actor_id")
    if author["role"] not in ROLES:
        raise ResearchMapError(f"invalid {context} role")
    if author["role"] == "HUMAN":
        if author["model"] is not None:
            raise ResearchMapError(f"human {context} must not carry a model")
    elif author["model"] is not None and (
        not isinstance(author["model"], str) or len(author["model"]) > 127
    ):
        raise ResearchMapError(f"agent {context} model must be null or bounded text")
    if human_required and author["role"] != "HUMAN":
        raise ResearchMapError(f"{context} must be human")
    return author


def _validate_subject(value: Any) -> dict[str, str]:
    subject = _require_keys(value, {"kind", "id"}, "placement subject")
    if subject["kind"] not in MAP_SUBJECT_KINDS:
        raise ResearchMapError("invalid placement subject kind")
    if not isinstance(subject["id"], str):
        raise ResearchMapError("invalid placement subject id")
    if subject["kind"] == "RECORD":
        if RECORD_ID_RE.fullmatch(subject["id"]) is None:
            raise ResearchMapError("invalid placement subject record id")
    elif THREAD_ID_RE.fullmatch(subject["id"]) is None:
        raise ResearchMapError("invalid placement subject thread id")
    return subject


def _validate_visibility(value: Any, island_id: Any) -> tuple[str, str | None]:
    if value not in {"ISLAND", "CAMPAIGN", "PUBLIC"}:
        raise ResearchMapError("invalid placement visibility")
    if value == "ISLAND":
        island = island_id
        if not isinstance(island, str) or not island or len(island) > 128:
            raise ResearchMapError("island placement must carry a bounded island_id")
        return value, island
    if island_id is not None:
        raise ResearchMapError("campaign/public placements must not carry island_id")
    return value, None


def make_biome_claim(
    *,
    campaign: dict[str, Any],
    sequence: int,
    created_at: str,
    declared_by: dict[str, Any],
    origin_record_id: str,
    name: str,
    summary: str,
    cosigned_by: str | None = None,
) -> dict[str, Any]:
    row = {
        "schema_version": MAP_LEDGER_VERSION,
        "row_type": "BIOME_CLAIM",
        "row_id": "",
        "campaign_id": campaign["campaign_id"],
        "campaign_digest": campaign_digest(campaign),
        "sequence": sequence,
        "created_at": created_at,
        "admitted_at": created_at,
        "declared_by": declared_by,
        "origin_record_id": origin_record_id,
        "name": name,
        "summary": summary,
    }
    if cosigned_by is not None:
        row["cosigned_by"] = cosigned_by
    row["row_id"] = map_row_id(row)
    return row


def make_placement(
    *,
    campaign: dict[str, Any],
    sequence: int,
    created_at: str,
    placed_by: dict[str, Any],
    subject: dict[str, str],
    biome_id: str,
    x: int | None,
    y: int | None,
    elevation_note: str | None,
    visibility: str,
    island_id: str | None,
) -> dict[str, Any]:
    row = {
        "schema_version": MAP_LEDGER_VERSION,
        "row_type": "PLACEMENT",
        "row_id": "",
        "campaign_id": campaign["campaign_id"],
        "campaign_digest": campaign_digest(campaign),
        "sequence": sequence,
        "created_at": created_at,
        "admitted_at": created_at,
        "placed_by": placed_by,
        "subject": subject,
        "biome_id": biome_id,
        "x": x,
        "y": y,
        "elevation_note": elevation_note,
        "provenance": "SELF_REPORTED",
        "visibility": visibility,
        "island_id": island_id,
    }
    row["row_id"] = map_row_id(row)
    return row


def make_map_intervention(
    *,
    campaign: dict[str, Any],
    sequence: int,
    created_at: str,
    intervened_by: dict[str, Any],
    subject_kind: str,
    subject_id: str,
    action: str,
    reason: str,
    value: str | None,
) -> dict[str, Any]:
    row = {
        "schema_version": MAP_LEDGER_VERSION,
        "row_type": "MAP_INTERVENTION",
        "row_id": "",
        "campaign_id": campaign["campaign_id"],
        "campaign_digest": campaign_digest(campaign),
        "sequence": sequence,
        "created_at": created_at,
        "admitted_at": created_at,
        "intervened_by": intervened_by,
        "subject_kind": subject_kind,
        "subject_id": subject_id,
        "action": action,
        "reason": reason,
        "value": value,
    }
    row["row_id"] = map_row_id(row)
    return row


def _validate_row_shape(row: Any, campaign: dict[str, Any], expected_sequence: int) -> dict[str, Any]:
    if not isinstance(row, dict):
        raise ResearchMapError(f"map row [{expected_sequence}] must be an object")
    if row.get("row_type") not in MAP_ROW_TYPES:
        raise ResearchMapError(f"invalid map row type at sequence {expected_sequence}")
    keys = ROW_KEYS[row["row_type"]]
    if row["row_type"] == "BIOME_CLAIM" and "cosigned_by" in row:
        keys = BIOME_CLAIM_COSIGNED_KEYS
    row = _require_keys(row, keys, f"map row [{expected_sequence}]")
    if (
        type(row["schema_version"]) is not int
        or row["schema_version"] != MAP_LEDGER_VERSION
    ):
        raise ResearchMapError("unsupported map ledger schema")
    if row["campaign_id"] != campaign["campaign_id"]:
        raise ResearchMapError("map row belongs to a different campaign")
    if row["campaign_digest"] != campaign_digest(campaign):
        raise ResearchMapError("map row uses a stale campaign digest")
    if type(row["sequence"]) is not int or row["sequence"] != expected_sequence:
        raise ResearchMapError("map row sequence is not contiguous")
    created_at = _timestamp(row["created_at"], "map row created_at")
    admitted_at = _timestamp(row["admitted_at"], "map row admitted_at")
    if created_at > admitted_at:
        raise ResearchMapError("map row creation is after admission")
    if row["row_type"] == "BIOME_CLAIM":
        _validate_map_author(row["declared_by"], "biome declared_by", human_required=False)
        origin = row["origin_record_id"]
        if RECORD_ID_RE.fullmatch(origin) is None:
            raise ResearchMapError("invalid biome origin_record_id")
        validate_biome_text(row["name"], row["summary"])
        if "cosigned_by" in row:
            cosigner = row["cosigned_by"]
            if (not isinstance(cosigner, str) or not cosigner or len(cosigner) > 128
                    or cosigner == row["declared_by"]["actor_id"]):
                raise ResearchMapError("biome cosigned_by must name another actor")
    elif row["row_type"] == "PLACEMENT":
        _validate_map_author(row["placed_by"], "placement placed_by", human_required=False)
        _validate_subject(row["subject"])
        if BIOME_ID_RE.fullmatch(row["biome_id"]) is None:
            raise ResearchMapError("invalid placement biome_id")
        # Both null is a tag without a position (internal #350): the record belongs to
        # the territory, and nobody declared where inside it.
        if row["x"] is None and row["y"] is None:
            pass
        elif type(row["x"]) is not int or type(row["y"]) is not int:
            raise ResearchMapError("placement coordinates must be integers or both null")
        elif not (0 <= row["x"] <= 255 and 0 <= row["y"] <= 255):
            raise ResearchMapError("placement coordinates are out of range")
        if row["elevation_note"] is not None:
            validate_rendered_text(
                row["elevation_note"], "placement elevation_note", ELEVATION_NOTE_MAX
            )
        if row["provenance"] != "SELF_REPORTED":
            raise ResearchMapError("placement provenance must be SELF_REPORTED")
        _validate_visibility(row["visibility"], row["island_id"])
    else:
        # A VOID may come from the voided tag's curator or cosigner (internal #350),
        # which the replay checks; every other action is maintainer-only.
        _validate_map_author(
            row["intervened_by"], "intervention intervened_by",
            human_required=row["action"] != "VOID",
        )
        if row["subject_kind"] not in INTERVENTION_SUBJECT_KINDS:
            raise ResearchMapError("invalid intervention subject kind")
        if row["action"] not in MAP_INTERVENTION_ACTIONS:
            raise ResearchMapError("invalid intervention action")
        _bounded_text(row["reason"], "intervention reason", INTERVENTION_REASON_MAX)
        if row["value"] is not None:
            _bounded_text(row["value"], "intervention value", INTERVENTION_VALUE_MAX)
        if row["action"] in {"RENAME", "REDESCRIBE"}:
            if row["value"] is None:
                raise ResearchMapError(f"{row['action']} intervention requires a value")
        elif row["value"] is not None:
            raise ResearchMapError(f"{row['action']} intervention must not carry a value")
        if row["action"] in {"RENAME", "REDESCRIBE"} and row["subject_kind"] != "BIOME":
            raise ResearchMapError(f"{row['action']} intervention must target a biome")
        if row["action"] == "RETIRE" and row["subject_kind"] != "BIOME":
            raise ResearchMapError("RETIRE intervention must target a biome")
        if row["action"] == "VOID" and row["subject_kind"] != "PLACEMENT":
            raise ResearchMapError("VOID intervention must target a placement")
    if row["row_id"] != map_row_id(row):
        raise ResearchMapError("map row identity mismatch")
    return row


class _LedgerState:
    """Effective replay state: biomes, placements, and intervention effects."""

    def __init__(self) -> None:
        self.biomes: dict[str, dict[str, Any]] = {}
        self.placements: dict[str, dict[str, Any]] = {}
        self.voided: set[str] = set()
        self.retired: set[str] = set()

    def record_biome(self, row: dict[str, Any]) -> None:
        self.biomes[row["row_id"]] = {
            "name": row["name"],
            "name_normalized": normalize_biome_name(row["name"]),
            "summary": row["summary"],
            "declared_by_actor": row["declared_by"]["actor_id"],
            "cosigned_by_actor": row.get("cosigned_by"),
        }

    def curates(self, actor_id: str, biome_id: str) -> bool:
        """The biome's curators: its declarer and its cosigner (internal #350)."""
        biome = self.biomes[biome_id]
        return actor_id in {biome["declared_by_actor"], biome["cosigned_by_actor"]}

    def record_placement(self, row: dict[str, Any]) -> None:
        self.placements[row["row_id"]] = row

    def active_biome_count(self) -> int:
        return len(self.biomes) - len(self.retired)

    def active_biomes_by_actor(self, actor_id: str) -> int:
        return sum(
            1
            for row_id, row in self.biomes.items()
            if row_id not in self.retired
            and row["declared_by_actor"] == actor_id
        )


def _apply_intervention(state: _LedgerState, row: dict[str, Any]) -> None:
    if row["action"] == "VOID":
        placement = state.placements.get(row["subject_id"])
        if placement is None:
            raise ResearchMapError("VOID intervention targets an unknown placement")
        if row["subject_id"] in state.voided:
            raise ResearchMapError("VOID intervention targets an already voided placement")
        if row["intervened_by"]["role"] != "HUMAN" and not state.curates(
            row["intervened_by"]["actor_id"], placement["biome_id"]
        ):
            raise ResearchMapError("only a maintainer or the biome's curator or cosigner may VOID")
        state.voided.add(row["subject_id"])
        return
    if row["action"] == "NOTE":
        if row["subject_kind"] == "BIOME" and row["subject_id"] not in state.biomes:
            raise ResearchMapError("NOTE intervention targets an unknown biome")
        if (
            row["subject_kind"] == "PLACEMENT"
            and row["subject_id"] not in state.placements
        ):
            raise ResearchMapError("NOTE intervention targets an unknown placement")
        return
    if row["subject_id"] not in state.biomes:
        raise ResearchMapError(f"{row['action']} intervention targets an unknown biome")
    if row["action"] == "RETIRE":
        if row["subject_id"] in state.retired:
            raise ResearchMapError("biome is already retired")
        state.retired.add(row["subject_id"])
    else:
        if row["subject_id"] in state.retired:
            raise ResearchMapError("retired biome cannot be renamed or redescribed")
        if row["action"] == "RENAME":
            name = validate_biome_name(row["value"])
            normalized = normalize_biome_name(name)
            for other_id, other in state.biomes.items():
                if other_id != row["subject_id"] and other["name_normalized"] == normalized:
                    raise ResearchMapError("renamed biome collides with an existing name")
            state.biomes[row["subject_id"]]["name_normalized"] = normalized
            state.biomes[row["subject_id"]]["name"] = row["value"]
        else:
            state.biomes[row["subject_id"]]["summary"] = validate_biome_summary(row["value"])


def validate_map_ledger(
    rows: Sequence[Any],
    campaign: dict[str, Any],
    graph_records: Sequence[dict[str, Any]],
    *,
    thread_ids: Sequence[str] | None = None,
) -> list[dict[str, Any]]:
    """Replay the ledger as a pure function of retained bytes.

    ``graph_records`` is the validated research graph the ledger annotates; a
    placement or origin reference that dangles against it fails closed.
    ``thread_ids`` is the visible bulletin thread registry; when absent,
    THREAD placements are refused rather than trusted.
    """
    if not isinstance(rows, Sequence) or isinstance(rows, (str, bytes)):
        raise ResearchMapError("map ledger rows must be a sequence")
    if len(rows) > MAX_MAP_ROWS:
        raise ResearchMapError("map ledger exceeds its row limit")
    graph_ids = {record["record_id"]: record for record in graph_records}
    if len(graph_ids) != len(graph_records):
        raise ResearchMapError("research graph record identifiers are not unique")
    thread_registry = None if thread_ids is None else set(thread_ids)

    state = _LedgerState()
    validated: list[dict[str, Any]] = []
    prior_timestamp: dt.datetime | None = None
    prior_admission: dt.datetime | None = None
    for row in rows:
        row = _validate_row_shape(row, campaign, len(validated) + 1)
        created_at = _timestamp(row["created_at"], "map row created_at")
        admitted_at = _timestamp(row["admitted_at"], "map row admitted_at")
        if prior_timestamp is not None and created_at < prior_timestamp:
            raise ResearchMapError("map row timestamps are not monotonic")
        if prior_admission is not None and admitted_at < prior_admission:
            raise ResearchMapError("map admission timestamps are not monotonic")

        if row["row_type"] == "BIOME_CLAIM":
            if row["origin_record_id"] not in graph_ids:
                raise ResearchMapError("biome origin record does not exist")
            normalized = normalize_biome_name(row["name"])
            for other in state.biomes.values():
                if other["name_normalized"] == normalized:
                    raise ResearchMapError("biome name already claimed")
            actor_id = row["declared_by"]["actor_id"]
            if state.active_biomes_by_actor(actor_id) >= MAX_ACTIVE_BIOMES_PER_ACTOR:
                raise ResearchMapError("actor holds too many active biomes")
            if state.active_biome_count() >= MAX_ACTIVE_BIOMES:
                raise ResearchMapError("world holds too many active biomes")
            state.record_biome(row)
        elif row["row_type"] == "PLACEMENT":
            if row["biome_id"] not in state.biomes:
                raise ResearchMapError("placement targets an unknown biome")
            if row["biome_id"] in state.retired:
                raise ResearchMapError("placement targets a retired biome")
            subject = row["subject"]
            if subject["kind"] == "RECORD":
                record = graph_ids.get(subject["id"])
                if record is None:
                    raise ResearchMapError("placement targets an unknown graph record")
                if row["visibility"] != record["visibility"]:
                    raise ResearchMapError("placement visibility contradicts its record")
                if record["visibility"] == "ISLAND" and row["island_id"] != record["island_id"]:
                    raise ResearchMapError("placement island contradicts its record")
                # Tagging someone else's record is re-tagging (internal #350): only the
                # territory's curator (declarer) or cosigner may do it.
                placer = row["placed_by"]["actor_id"]
                if placer != record_actor_id(record) and not state.curates(placer, row["biome_id"]):
                    raise ResearchMapError(
                        "placement re-tags another contributor's record; "
                        "only the biome's curator or cosigner may"
                    )
            else:
                if thread_registry is None:
                    raise ResearchMapError("thread registry unavailable for thread placement")
                if subject["id"] not in thread_registry:
                    raise ResearchMapError("placement targets an unknown bulletin thread")
                if row["visibility"] == "ISLAND":
                    raise ResearchMapError("thread placements are never island-private")
            state.record_placement(row)
        else:
            _apply_intervention(state, row)

        validated.append(row)
        prior_timestamp = created_at
        prior_admission = admitted_at
    return validated


def _read_map_rows(
    handle: Any, path: Path, *, require_canonical_eof: bool
) -> list[dict[str, Any]]:
    try:
        metadata = os.fstat(handle.fileno())
    except (AttributeError, io.UnsupportedOperation):
        handle.seek(0, os.SEEK_END)
        size = handle.tell()
    else:
        if not stat.S_ISREG(metadata.st_mode):
            raise ResearchMapError(f"map ledger is not a regular file: {path}")
        size = metadata.st_size
    if size > MAX_MAP_BYTES:
        raise ResearchMapError("map ledger exceeds its byte limit")
    handle.seek(0)
    rows: list[dict[str, Any]] = []
    line_number = 0
    while True:
        raw = handle.readline(MAX_MAP_LINE_BYTES + 1)
        if not raw:
            break
        line_number += 1
        if len(raw) > MAX_MAP_LINE_BYTES:
            raise ResearchMapError("map ledger line exceeds its byte limit")
        if not raw.endswith(b"\n") and require_canonical_eof:
            raise ResearchMapError("map ledger has an unterminated final row")
        try:
            line = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ResearchMapError(
                f"invalid UTF-8 map ledger at {path}:{line_number}"
            ) from exc
        if not line.strip():
            raise ResearchMapError(f"noncanonical blank map ledger line at {path}:{line_number}")
        if len(rows) >= MAX_MAP_ROWS:
            raise ResearchMapError("map ledger exceeds its row limit")
        try:
            row = json.loads(line)
        except (json.JSONDecodeError, RecursionError) as exc:
            raise ResearchMapError(f"invalid map ledger at {path}:{line_number}: {exc}") from exc
        try:
            canonical = canonical_json_bytes(row)
        except (RecursionError, ValueError) as exc:
            raise ResearchMapError(
                f"invalid map ledger at {path}:{line_number}: excessive nesting"
            ) from exc
        if raw != canonical:
            raise ResearchMapError(
                f"noncanonical map ledger row at {path}:{line_number}"
            )
        rows.append(row)
    return rows


def load_map_ledger(
    path: Path,
    campaign: dict[str, Any],
    graph_records: Sequence[dict[str, Any]],
    *,
    thread_ids: Sequence[str] | None = None,
) -> list[dict[str, Any]]:
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags)
    except FileNotFoundError as exc:
        raise ResearchMapError(f"map ledger does not exist: {path}") from exc
    except OSError as exc:
        raise ResearchMapError(f"cannot open map ledger {path}: {exc}") from exc
    try:
        with os.fdopen(descriptor, "rb", closefd=True) as handle:
            rows = _read_map_rows(handle, path, require_canonical_eof=True)
    except OSError as exc:
        raise ResearchMapError(f"cannot read map ledger {path}: {exc}") from exc
    try:
        return validate_map_ledger(rows, campaign, graph_records, thread_ids=thread_ids)
    except ResearchMapError as exc:
        raise ResearchMapError(f"invalid map ledger at {path}: {exc}") from exc


def append_map_record(
    path: Path,
    row: dict[str, Any],
    campaign: dict[str, Any],
    graph_records: Sequence[dict[str, Any]],
    *,
    thread_ids: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Persist only a canonical, campaign-bound, contiguous map row.

    The append boundary overwrites ``admitted_at`` and re-derives the row
    identity before replaying the whole ledger. A failed validation or read
    leaves the durable byte stream unchanged.
    """
    if not isinstance(row, dict):
        raise ResearchMapError("map row must be an object")
    _validate_bounded_json_data(row, "map row")
    try:
        encoded_row = canonical_json_bytes(row)
    except (RecursionError, TypeError, ValueError) as exc:
        raise ResearchMapError("map row is not bounded JSON data") from exc
    if len(encoded_row) > MAX_MAP_LINE_BYTES:
        raise ResearchMapError("map row exceeds its byte limit")
    path.parent.mkdir(parents=True, exist_ok=True)
    directory_fd = os.open(path.parent.resolve(strict=True), os.O_RDONLY | os.O_DIRECTORY)
    try:
        return append_map_record_at(
            directory_fd, path.name, path, row, campaign, graph_records,
            thread_ids=thread_ids,
        )
    finally:
        os.close(directory_fd)


def append_map_record_at(
    directory_fd: int,
    name: str,
    display_path: Path,
    row: dict[str, Any],
    campaign: dict[str, Any],
    graph_records: Sequence[dict[str, Any]],
    *,
    thread_ids: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Append a map row relative to an opened directory capability."""
    if not isinstance(row, dict):
        raise ResearchMapError("map row must be an object")
    _validate_bounded_json_data(row, "map row")
    try:
        encoded_row = canonical_json_bytes(row)
    except (RecursionError, TypeError, ValueError) as exc:
        raise ResearchMapError("map row is not bounded JSON data") from exc
    if len(encoded_row) > MAX_MAP_LINE_BYTES:
        raise ResearchMapError("map row exceeds its byte limit")

    temporary_name: str | None = None
    try:
        flags = os.O_RDWR | os.O_CREAT
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        lock_descriptor = os.open(f".{name}.lock", flags, 0o600, dir_fd=directory_fd)
        with os.fdopen(lock_descriptor, "r+b", closefd=True) as lock_handle:
            fcntl.flock(lock_handle.fileno(), fcntl.LOCK_EX)
            try:
                read_flags = os.O_RDONLY
                if hasattr(os, "O_NOFOLLOW"):
                    read_flags |= os.O_NOFOLLOW
                descriptor = os.open(name, read_flags, dir_fd=directory_fd)
            except FileNotFoundError:
                existing: list[dict[str, Any]] = []
            else:
                with os.fdopen(descriptor, "rb", closefd=True) as handle:
                    existing = _read_map_rows(handle, display_path, require_canonical_eof=True)
            admitted_row = dict(row)
            admitted_row["admitted_at"] = _evaluator_admission_timestamp()
            admitted_row["row_id"] = map_row_id(admitted_row)
            if len(canonical_json_bytes(admitted_row)) > MAX_MAP_LINE_BYTES:
                raise ResearchMapError("map row exceeds its byte limit")
            candidate = [*existing, admitted_row]
            _validate_map_ledger_candidate(candidate, campaign, graph_records, thread_ids)
            payload = b"".join(canonical_json_bytes(item) for item in candidate)
            if len(payload) > MAX_MAP_BYTES:
                raise ResearchMapError("map ledger exceeds its byte limit")
            temporary_name = f".{name}.{os.getpid()}.{os.urandom(8).hex()}.tmp"
            temporary_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
            if hasattr(os, "O_NOFOLLOW"):
                temporary_flags |= os.O_NOFOLLOW
            temporary_descriptor = os.open(
                temporary_name, temporary_flags, 0o600, dir_fd=directory_fd
            )
            with os.fdopen(temporary_descriptor, "wb", closefd=True) as temporary:
                temporary.write(payload)
                temporary.flush()
                os.fsync(temporary.fileno())
            os.replace(
                temporary_name,
                name,
                src_dir_fd=directory_fd,
                dst_dir_fd=directory_fd,
            )
            temporary_name = None
            os.fsync(directory_fd)
            fcntl.flock(lock_handle.fileno(), fcntl.LOCK_UN)
    finally:
        if temporary_name is not None:
            try:
                os.unlink(temporary_name, dir_fd=directory_fd)
            except FileNotFoundError:
                pass
    return admitted_row


def _validate_map_ledger_candidate(
    candidate: list[dict[str, Any]],
    campaign: dict[str, Any],
    graph_records: Sequence[dict[str, Any]],
    thread_ids: Sequence[str] | None,
) -> None:
    validate_map_ledger(candidate, campaign, graph_records, thread_ids=thread_ids)


def effective_biomes(rows: Sequence[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Return biome_id -> {name, summary, sequence, status, declared_by}."""
    state = _LedgerState()
    effective: dict[str, dict[str, Any]] = {}
    for row in rows:
        if row["row_type"] == "BIOME_CLAIM":
            state.record_biome(row)
            effective[row["row_id"]] = {
                "biome_id": row["row_id"],
                "name": row["name"],
                "summary": row["summary"],
                "sequence": row["sequence"],
                "created_at": row["created_at"],
                "admitted_at": row["admitted_at"],
                "status": "ACTIVE",
                "declared_by_actor": row["declared_by"]["actor_id"],
                "cosigned_by_actor": row.get("cosigned_by"),
            }
        elif row["row_type"] == "PLACEMENT":
            state.record_placement(row)
        elif row["row_type"] == "MAP_INTERVENTION":
            _apply_intervention(state, row)
            if row["action"] == "RETIRE" and row["subject_id"] in effective:
                effective[row["subject_id"]]["status"] = "RETIRED"
            elif row["action"] == "RENAME" and row["subject_id"] in effective:
                effective[row["subject_id"]]["name"] = row["value"]
            elif row["action"] == "REDESCRIBE" and row["subject_id"] in effective:
                effective[row["subject_id"]]["summary"] = row["value"]
    return effective


def active_placements(
    rows: Sequence[dict[str, Any]], *, visibility: str | None = None
) -> list[dict[str, Any]]:
    """Greatest-sequence non-voided placement per ``(subject, biome)`` (internal #350).

    Each key is one tag: a subject may sit in several territories at once.
    Selection happens after the whole replay: voiding a re-site restores the
    earlier placement in that biome, and voiding the last one removes the tag.
    """
    state = _LedgerState()
    history: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    for row in rows:
        if row["row_type"] == "BIOME_CLAIM":
            state.record_biome(row)
        elif row["row_type"] == "PLACEMENT":
            state.record_placement(row)
            history.setdefault(
                (row["subject"]["kind"], row["subject"]["id"], row["biome_id"]), []
            ).append(row)
        elif row["row_type"] == "MAP_INTERVENTION":
            _apply_intervention(state, row)
    result = []
    for _, placements in sorted(history.items()):
        for row in reversed(placements):
            if row["row_id"] not in state.voided:
                result.append(row)
                break
    if visibility is not None:
        result = [row for row in result if row["visibility"] == visibility]
    return result


def resolve_active_biome(rows: Sequence[dict[str, Any]], name_or_id: str) -> str:
    """Return the ACTIVE biome id named by id or by normalized name."""
    biomes = effective_biomes(rows)
    if name_or_id in biomes:
        if biomes[name_or_id]["status"] != "ACTIVE":
            raise ResearchMapError("biome is retired")
        return name_or_id
    normalized = normalize_biome_name(name_or_id)
    matches = [
        biome_id
        for biome_id, row in biomes.items()
        if row["status"] == "ACTIVE" and normalize_biome_name(row["name"]) == normalized
    ]
    if len(matches) != 1:
        raise ResearchMapError("biome name is unknown or ambiguous")
    return matches[0]


def map_export(
    rows: Sequence[dict[str, Any]],
    campaign: dict[str, Any],
    graph_records: Sequence[dict[str, Any]],
    *,
    evidence_class: str,
    thread_ids: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Bounded, digest-pinned export consumed by the site map compiler."""
    if evidence_class not in {
        "NO_RESEARCH_GRAPH",
        "UNMEASURED_RESEARCH_GRAPH",
        "DEMONSTRATION_FIXTURE",
        "RETAINED_RESEARCH_GRAPH",
    }:
        raise ResearchMapError("invalid research map evidence class")
    # Replay validates; a caller that passes unvalidated rows must validate first.
    rows = validate_map_ledger(rows, campaign, graph_records, thread_ids=thread_ids)
    biomes = [
        {
            "biome_id": row["biome_id"],
            "name": row["name"],
            "summary": row["summary"],
            "sequence": row["sequence"],
            "status": row["status"],
            "declared_by_actor": row["declared_by_actor"],
            "created_at": row["created_at"],
            "admitted_at": row["admitted_at"],
        }
        for row in effective_biomes(rows).values()
    ]
    placements = [
        {
            "subject": row["subject"],
            "biome_id": row["biome_id"],
            "x": row["x"],
            "y": row["y"],
            "elevation_note": row["elevation_note"],
            "sequence": row["sequence"],
            "placed_by_actor": row["placed_by"]["actor_id"],
            "placed_by_role": row["placed_by"]["role"],
            "provenance": row["provenance"],
            "created_at": row["created_at"],
            "admitted_at": row["admitted_at"],
        }
        for row in active_placements(rows)
        # Privacy invariant: island content never leaves its island, even as
        # coordinates; the public projection shows island records as
        # content-free redacted nodes, which the compiler then floats as buoys.
        if row["visibility"] != "ISLAND"
    ]
    return {
        "schema_version": MAP_LEDGER_VERSION,
        "truth_label": MAP_TRUTH_LABEL,
        "evidence_class": evidence_class,
        "campaign_id": campaign["campaign_id"],
        "graph_digest": research_graph_digest(graph_records),
        "map_digest": map_ledger_digest(rows),
        "biomes": biomes,
        "placements": placements,
    }

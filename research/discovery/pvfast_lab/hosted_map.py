"""Replay the hosted research-map feed into the public world ledger.

The credential-free bridge of docs/RESEARCH_MAP_V1.md §6.2. The Worker's
public ``/api/participation/map`` feed carries biome claims (ACTIVE once a
second contributor co-signed them) and the self-reported placement of every
admitted, published proposal. This module appends those through the same
ledger rules the owner CLI uses, so no maintainer applies them by hand.

Hosted content is untrusted input. A feed that is malformed, unknown, split across
moved snapshots, or for another campaign fails closed before anything is
written. A single hosted row
the ledger refuses (forbidden vocabulary, a name the ledger already holds, a
cap, a record not yet imported) is reported and skipped, never forced, so one
participant cannot block every refresh. Rows already applied are recognised
by content and skipped, which makes a repeated refresh a no-op.
"""
from __future__ import annotations

import datetime as dt
import json
import re
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from .remote_client import USER_AGENT
from .research_graph import campaign_digest, record_actor_id, record_biomes, record_executor
from .research_map import (
    ResearchMapError,
    append_map_record,
    load_map_ledger,
    make_biome_claim,
    make_placement,
    normalize_biome_name,
    resolve_active_biome,
)

MAX_PAGE_BYTES = 4 * 1024 * 1024
MAX_PAGES = 1_000
PAGE_LIMIT = 100
HOSTED_ACTOR_RE = re.compile(r"^github-[0-9]{1,32}$")
HOSTED_ID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
RECORD_REF_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
BIOME_ID_RE = re.compile(r"^bim1_[0-9a-f]{64}$")
HOSTED_ROLE = "OPEN_EXPLORER"
TRUTH_LABEL = "SELF_REPORTED_PLACEMENT_PRESENTATION_ONLY"
FEED_KEYS = {"schema_version", "truth_label", "campaign_digest", "snapshot_id",
             "biome_claims", "placements"}
PAGE_KEYS = FEED_KEYS | {"next_claims_cursor", "next_placements_cursor"}
CLAIM_KEYS = {"claim_id", "sequence", "state", "name", "summary", "origin_record_id",
              "declared_by", "created_at", "cosigned_by", "cosigned_at"}
PLACEMENT_KEYS = {"proposal_id", "sequence", "record_id", "placed_by", "placement",
                  "admitted_at"}


class HostedMapError(RuntimeError):
    def __init__(self, reason_code: str, detail: str) -> None:
        super().__init__(f"{reason_code}: {detail}")
        self.reason_code = reason_code


def _invalid(detail: str) -> HostedMapError:
    return HostedMapError("HOSTED_MAP_INVALID", detail)


def _fetch_page(origin: str, claims_cursor: int, placements_cursor: int,
                timeout: int, campaign_digest: str | None = None) -> Any:
    request = urllib.request.Request(
        f"{origin.rstrip('/')}/api/participation/map?claims_cursor={claims_cursor}"
        f"&placements_cursor={placements_cursor}&limit={PAGE_LIMIT}"
        + ("" if campaign_digest is None else f"&campaign_digest={campaign_digest}"),
        headers={"Accept": "application/json", "User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read(MAX_PAGE_BYTES + 1)
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise HostedMapError("HOSTED_TRANSPORT_FAILURE", "hosted map request failed") from exc
    if len(raw) > MAX_PAGE_BYTES:
        raise _invalid("hosted map page exceeds its byte limit")
    try:
        return json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError, RecursionError) as exc:
        raise _invalid("hosted map page is not valid JSON") from exc


def _next_cursor(value: Any, cursor: int) -> int | None:
    if value is None:
        return None
    if type(value) is not int or value <= cursor:
        raise _invalid("hosted map cursor does not advance")
    return value


def fetch_hosted_map(origin: str, *, timeout: int = 30,
                     campaign_digest: str | None = None) -> dict[str, Any]:
    """Read every page of the hosted map feed at one publication snapshot.

    Fails closed unless every page names the same campaign and snapshot and
    each cursor advances, so the importer never replays a partial or mixed
    feed. With ``campaign_digest`` (internal #461) it asks for that graph's map and
    refuses a page for another: a Worker before per-campaign graphs ignores
    the parameter and serves its default map."""
    claims_cursor = placements_cursor = 0
    claims_done = placements_done = False
    feed: dict[str, Any] | None = None
    for _ in range(MAX_PAGES):
        page = _fetch_page(origin, claims_cursor, placements_cursor, timeout, campaign_digest)
        if not isinstance(page, dict) or set(page) != PAGE_KEYS \
                or not isinstance(page["biome_claims"], list) \
                or not isinstance(page["placements"], list):
            raise _invalid("unexpected hosted map page shape")
        if campaign_digest is not None and page["campaign_digest"] != campaign_digest:
            raise HostedMapError("CAMPAIGN_MISMATCH",
                                 "the hosted map page names another campaign")
        identity = {key: page[key] for key in FEED_KEYS - {"biome_claims", "placements"}}
        if feed is None:
            feed = {**identity, "biome_claims": [], "placements": []}
        elif any(feed[key] != value for key, value in identity.items()):
            raise HostedMapError(
                "SNAPSHOT_MOVED", "the hosted map changed while paging; retry the refresh")
        if not claims_done:
            feed["biome_claims"].extend(page["biome_claims"])
            next_claims = _next_cursor(page["next_claims_cursor"], claims_cursor)
            claims_done = next_claims is None
            claims_cursor = next_claims if next_claims is not None else claims_cursor
        if not placements_done:
            feed["placements"].extend(page["placements"])
            next_placements = _next_cursor(page["next_placements_cursor"], placements_cursor)
            placements_done = next_placements is None
            placements_cursor = (next_placements if next_placements is not None
                                 else placements_cursor)
        if claims_done and placements_done:
            return feed
    raise _invalid("hosted map feed exceeded its page budget")


def _now() -> str:
    # Ledger rows carry the time they entered the ledger, like the owner CLI;
    # the hosted feed keeps the original claim and admission times.
    return dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z")


def _text(value: Any, maximum: int, *, optional: bool = False) -> bool:
    if value is None:
        return optional
    return isinstance(value, str) and 0 < len(value) <= maximum


def _is_int(value: Any, minimum: int = 0) -> bool:
    return type(value) is int and value >= minimum


def _hosted_author(value: Any, model_max: int) -> bool:
    return (isinstance(value, dict) and set(value) == {"actor_id", "model"}
            and isinstance(value["actor_id"], str)
            and HOSTED_ACTOR_RE.fullmatch(value["actor_id"]) is not None
            and _text(value["model"], model_max, optional=True))


def _valid_claim(row: Any) -> bool:
    if not isinstance(row, dict) or set(row) != CLAIM_KEYS:
        return False
    active = row["state"] == "ACTIVE"
    return (isinstance(row["claim_id"], str) and HOSTED_ID_RE.fullmatch(row["claim_id"]) is not None
            and _is_int(row["sequence"], 1)
            and row["state"] in {"PENDING", "ACTIVE", "EXPIRED"}
            and _text(row["name"], 48) and _text(row["summary"], 280)
            and isinstance(row["origin_record_id"], str)
            and RECORD_REF_RE.fullmatch(row["origin_record_id"]) is not None
            and _hosted_author(row["declared_by"], 127)
            and _is_int(row["created_at"])
            and (isinstance(row["cosigned_by"], str)
                 and HOSTED_ACTOR_RE.fullmatch(row["cosigned_by"]) is not None
                 and _is_int(row["cosigned_at"])
                 if active else row["cosigned_by"] is None and row["cosigned_at"] is None))


def _valid_placement(row: Any) -> bool:
    if not isinstance(row, dict) or set(row) != PLACEMENT_KEYS:
        return False
    placement = row["placement"]
    return (isinstance(row["proposal_id"], str)
            and HOSTED_ID_RE.fullmatch(row["proposal_id"]) is not None
            and _is_int(row["sequence"], 1)
            and isinstance(row["record_id"], str)
            and RECORD_REF_RE.fullmatch(row["record_id"]) is not None
            and _hosted_author(row["placed_by"], 128)
            and (row["admitted_at"] is None or _is_int(row["admitted_at"]))
            and isinstance(placement, dict)
            and set(placement) == {"biome", "x", "y", "elevation_note"}
            and (_text(placement["biome"], 64)
                 or (isinstance(placement["biome"], str)
                     and BIOME_ID_RE.fullmatch(placement["biome"]) is not None))
            and _is_int(placement["x"]) and placement["x"] <= 255
            and _is_int(placement["y"]) and placement["y"] <= 255
            and _text(placement["elevation_note"], 120, optional=True))


def _retained(records: list[dict[str, Any]], record_id: str | None) -> dict[str, Any]:
    matches = [record for record in records if record["record_id"] == record_id]
    if len(matches) != 1:
        raise ResearchMapError("record is not imported yet")
    return matches[0]


def _validate_feed(feed: Any, campaign: dict[str, Any]) -> tuple[list, list]:
    """Check the whole feed's structure before anything is written.

    Anything malformed, unknown, or ambiguous fails the whole replay here;
    only ledger policy (vocabulary, caps, imports, ownership) is left to
    per-row refusal."""
    if not isinstance(feed, dict) or set(feed) != FEED_KEYS or feed["schema_version"] != 1 \
            or feed["truth_label"] != TRUTH_LABEL \
            or not isinstance(feed["biome_claims"], list) \
            or not isinstance(feed["placements"], list):
        raise _invalid("unexpected hosted map feed shape")
    if feed["campaign_digest"] is None:
        if feed["biome_claims"] or feed["placements"] or feed["snapshot_id"] is not None:
            raise _invalid("unpublished feed carries rows")
        return [], []
    for key in ("campaign_digest", "snapshot_id"):
        if not isinstance(feed[key], str) or DIGEST_RE.fullmatch(feed[key]) is None:
            raise _invalid(f"hosted {key} is not canonical")
    if feed["campaign_digest"] != campaign_digest(campaign):
        raise HostedMapError("CAMPAIGN_MISMATCH",
                             "the hosted map belongs to a different campaign")
    for rows, check, kind in ((feed["biome_claims"], _valid_claim, "claim"),
                              (feed["placements"], _valid_placement, "placement")):
        if not all(check(row) for row in rows):
            raise _invalid(f"hosted map carries a malformed {kind}")
        if len({row["sequence"] for row in rows}) != len(rows):
            raise _invalid(f"hosted map repeats a {kind} sequence")
    return (sorted(feed["biome_claims"], key=lambda item: item["sequence"]),
            sorted(feed["placements"], key=lambda item: item["sequence"]))


def import_hosted_map(
    feed: Any,
    *,
    campaign: dict[str, Any],
    records: list[dict[str, Any]],
    identity_map: dict[str, str],
    map_path: Path,
) -> dict[str, Any]:
    """Append every not-yet-applied ACTIVE claim and admitted placement.

    ``identity_map`` is the graph importer's hosted -> retained record id map,
    so hosted references resolve to the records this repository retains.
    """
    claims, placements = _validate_feed(feed, campaign)
    rows = load_map_ledger(map_path, campaign, records) if map_path.exists() else []
    applied: list[dict[str, str]] = []
    skipped: list[dict[str, str]] = []
    present = 0

    def append(row: dict[str, Any]) -> None:
        nonlocal rows
        append_map_record(map_path, row, campaign, records)
        rows = load_map_ledger(map_path, campaign, records)

    for claim in claims:
        claim_id = claim["claim_id"]
        if claim["state"] != "ACTIVE":
            continue
        try:
            author = {"actor_id": claim["declared_by"]["actor_id"], "role": HOSTED_ROLE,
                      "model": claim["declared_by"]["model"]}
            name, summary = claim["name"], claim["summary"]
            if any(row["row_type"] == "BIOME_CLAIM"
                   and row["declared_by"]["actor_id"] == author["actor_id"]
                   and normalize_biome_name(row["name"]) == normalize_biome_name(name)
                   for row in rows):
                present += 1
                continue
            origin = _retained(
                records, identity_map.get(claim["origin_record_id"]))["record_id"]
            row = make_biome_claim(
                campaign=campaign, sequence=len(rows) + 1, created_at=_now(),
                declared_by=author, origin_record_id=origin, name=name, summary=summary,
                cosigned_by=claim["cosigned_by"])
            append(row)
            applied.append({"kind": "BIOME_CLAIM", "hosted_id": claim_id})
        except ResearchMapError as exc:
            skipped.append({"kind": "BIOME_CLAIM", "hosted_id": claim_id, "reason": str(exc)})

    for item in placements:
        proposal_id = item["proposal_id"]
        try:
            author = {"actor_id": item["placed_by"]["actor_id"]}
            record = _retained(records, identity_map.get(item["record_id"]))
            subject_id = record["record_id"]
            # Hostile-input check: a proposal may only place its own record.
            # The retained record's author, already validated by the graph,
            # is what the ledger row carries, not the feed's copy of it.
            if record_actor_id(record) != author["actor_id"]:
                raise ResearchMapError("placement author does not own the record")
            author = {"actor_id": record_actor_id(record), "role": record["author"]["role"],
                      "model": record_executor(record)[1]}
            placement = item["placement"]
            biome_id = resolve_active_biome(rows, placement["biome"])
            # A tagged record's position lies in one of its own tags (internal #350),
            # never in a territory its identity-bound biomes do not name.
            tags = record_biomes(record)
            if tags and biome_id not in tags:
                raise ResearchMapError("placement names a biome outside the record's tags")
            if any(row["row_type"] == "PLACEMENT"
                   and row["placed_by"]["actor_id"] == author["actor_id"]
                   and row["subject"] == {"kind": "RECORD", "id": subject_id}
                   and row["biome_id"] == biome_id and row["x"] == placement["x"]
                   and row["y"] == placement["y"]
                   and row["elevation_note"] == placement["elevation_note"]
                   for row in rows):
                present += 1
                continue
            visibility = record["visibility"]
            row = make_placement(
                campaign=campaign, sequence=len(rows) + 1, created_at=_now(),
                placed_by=author, subject={"kind": "RECORD", "id": subject_id},
                biome_id=biome_id, x=placement["x"], y=placement["y"],
                elevation_note=placement["elevation_note"], visibility=visibility,
                island_id=record["island_id"] if visibility == "ISLAND" else None)
            append(row)
            applied.append({"kind": "PLACEMENT", "hosted_id": proposal_id})
        except ResearchMapError as exc:
            skipped.append({"kind": "PLACEMENT", "hosted_id": proposal_id, "reason": str(exc)})

    # Every tag a v2 record carries (internal #350) becomes one placement keyed by
    # (record, biome), placed by the record's contributor, with no position
    # unless the placement above gave one. A tag already in the ledger, even a
    # VOIDed one, is never added again, so a curator's removal sticks.
    for record in records:
        for biome_id in record_biomes(record):
            subject = {"kind": "RECORD", "id": record["record_id"]}
            if any(row["row_type"] == "PLACEMENT" and row["subject"] == subject
                   and row["biome_id"] == biome_id for row in rows):
                present += 1
                continue
            try:
                visibility = record["visibility"]
                append(make_placement(
                    campaign=campaign, sequence=len(rows) + 1, created_at=_now(),
                    placed_by={"actor_id": record_actor_id(record),
                               "role": record["author"]["role"],
                               "model": record_executor(record)[1]},
                    subject=subject, biome_id=biome_id, x=None, y=None,
                    elevation_note=None, visibility=visibility,
                    island_id=record["island_id"] if visibility == "ISLAND" else None))
                applied.append({"kind": "TAG", "hosted_id": record["record_id"]})
            except ResearchMapError as exc:
                skipped.append({"kind": "TAG", "hosted_id": record["record_id"],
                                "reason": str(exc)})

    return {"applied": applied, "skipped": skipped, "already_present": present}

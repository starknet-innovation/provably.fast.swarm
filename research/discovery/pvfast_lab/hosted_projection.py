"""Validated snapshot adapter: hosted participation graph → the retained
research graph that the public site projects (internal audit #61 item 3).

A hosted D1 publication is invisible to the site until it passes through
the SAME validated export path as every other retained record. This module
fetches the hosted public graph at ONE pinned snapshot, revalidates every
record against the canonical research-core rules, re-sequences and
re-identifies the records into the retained graph file
(artifacts/public/research-graph.jsonl), and refuses to write anything
unless the merged graph validates as a whole.

Boundaries:
  - the browser never computes verdicts and never sees private intake;
    it keeps consuming the digest-pinned static projection exactly as
    before (export-site → contributors → layout → pins);
  - hosted records arrive only through maintainer admission; this adapter
    trusts nothing but the canonical validator;
  - record kinds map 1:1 onto the canonical record types of the record's
    own schema version (RECORD_TYPES, or RECORD_TYPES_V2 for v2); an
    admitted hosted kind outside that closed set fails closed
    (RECORD_TYPE_INVALID) rather than being coerced;
  - a snapshot that moves mid-walk, or a campaign mismatch against the
    projection campaign, aborts with nothing written.
"""
from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from .remote_client import USER_AGENT
from .research_graph import (
    GRAPH_SCHEMA_VERSION, MAX_GRAPH_BYTES, MAX_GRAPH_RECORDS, RECORD_TYPES,
    RECORD_TYPES_V2,
    SAFE_ID_RE, ResearchGraphError, _one_of,
    canonical_json_bytes, campaign_digest, research_record_id,
    load_research_graph, validate_research_graph,
)

# Hosted record fields the adapter preserves verbatim from the admitted
# canonical record published through the maintainer bridge.
_PASSTHROUGH_FIELDS = (
    "author", "visibility", "island_id", "created_at", "admitted_at",
    "title", "summary", "record_type", "evidence_refs", "payload",
)

# Canonical payload fields that carry record identities and must follow the
# same hosted→retained remapping as parent edges (canonical closed schema:
# REPRODUCTION.subject_record_id, FINALIST_HANDOFF.subject_record_id, and v2
# LEAD.external_claims[].source_record_id).
_PAYLOAD_IDENTITY_FIELDS = ("subject_record_id",)

IMPORT_STATE_SCHEMA = 2
MAX_IMPORT_STATE_BYTES = MAX_GRAPH_BYTES * 2
DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")


class HostedProjectionError(RuntimeError):
    def __init__(self, reason_code: str, detail: str) -> None:
        super().__init__(f"{reason_code}: {detail}")
        self.reason_code = reason_code


def fetch_hosted_graph(origin: str, *, limit: int = 50, timeout: int = 30,
                       campaign_digest: str | None = None,
                       maintainer_token: str | None = None) -> dict[str, Any]:
    """Page the hosted public graph. Fails closed unless every page reports
    the SAME snapshot identity (one coherent snapshot, no mixing).

    With ``campaign_digest`` (internal #461) it asks for that campaign's graph and
    refuses any page that names another: a Worker that predates per-campaign
    graphs ignores the parameter and would serve its default graph instead.

    A private research origin serves its graph only to members and to the
    maintainer secret, so its admitter sends ``maintainer_token``; a public
    origin never gets it."""
    origin = origin.rstrip("/")
    records: list[dict[str, Any]] = []
    cursor, snapshot_id, graph_campaign = 0, None, None
    pages = 0
    aggregate_bytes = 0
    while True:
        url = f"{origin}/api/participation/graph?cursor={cursor}&limit={limit}"
        if campaign_digest is not None:
            url += f"&campaign_digest={campaign_digest}"
        headers = {"Accept": "application/json", "User-Agent": USER_AGENT}
        if maintainer_token is not None:
            headers["X-Maintainer-Token"] = maintainer_token
        request = urllib.request.Request(url, headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                raw = response.read(4_194_305)
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise HostedProjectionError(
                "HOSTED_TRANSPORT_FAILURE",
                "hosted graph request failed") from exc
        if len(raw) > 4_194_304:
            raise HostedProjectionError(
                "HOSTED_GRAPH_INVALID", "hosted graph page exceeds its byte limit")
        try:
            page = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError, RecursionError) as exc:
            raise HostedProjectionError(
                "HOSTED_GRAPH_INVALID", "hosted graph page is not valid JSON") from exc
        pages += 1
        if pages > 1000:
            raise HostedProjectionError("GRAPH_TOO_LARGE",
                                        "hosted graph exceeded the page budget")
        if not isinstance(page, dict) or not isinstance(page.get("records"), list):
            raise HostedProjectionError("HOSTED_GRAPH_INVALID",
                                        "unexpected hosted graph page shape")
        page_snapshot = page.get("snapshot_id")
        page_campaign = page.get("campaign_digest")
        if (page_snapshot is not None
                and not isinstance(page_snapshot, str)) \
                or (isinstance(page_snapshot, str)
                    and not DIGEST_RE.fullmatch(page_snapshot)) \
                or (page_campaign is not None
                    and not isinstance(page_campaign, str)) \
                or (isinstance(page_campaign, str)
                    and not DIGEST_RE.fullmatch(page_campaign)):
            raise HostedProjectionError(
                "HOSTED_GRAPH_INVALID",
                "hosted snapshot and campaign identities must be canonical digests")
        if campaign_digest is not None and page_campaign != campaign_digest:
            raise HostedProjectionError(
                "CAMPAIGN_MISMATCH", "the hosted graph page names another campaign")
        if snapshot_id is None and pages == 1:
            snapshot_id, graph_campaign = page_snapshot, page_campaign
        elif page_snapshot != snapshot_id or page_campaign != graph_campaign:
            raise HostedProjectionError(
                "SNAPSHOT_MOVED",
                "the hosted graph changed while paging; retry with a fresh snapshot")
        for item in page["records"]:
            if len(records) >= MAX_GRAPH_RECORDS:
                raise HostedProjectionError(
                    "GRAPH_TOO_LARGE",
                    "hosted graph exceeds the canonical record-count limit")
            if not isinstance(item, dict):
                raise HostedProjectionError("HOSTED_GRAPH_INVALID",
                                            "hosted record is not an object")
            body = item.get("record", item)
            if not isinstance(body, dict):
                raise HostedProjectionError("HOSTED_GRAPH_INVALID",
                                            "hosted record body is not an object")
            aggregate_bytes += len(canonical_json_bytes(body))
            if aggregate_bytes > MAX_GRAPH_BYTES:
                raise HostedProjectionError(
                    "GRAPH_TOO_LARGE",
                    "hosted records exceed the canonical graph byte limit")
            records.append(item)
        next_cursor = page.get("next_cursor")
        if next_cursor is None:
            break
        if not isinstance(next_cursor, int) or next_cursor <= cursor:
            raise HostedProjectionError("HOSTED_GRAPH_INVALID",
                                        "invalid hosted pagination cursor")
        cursor = next_cursor
    if records and snapshot_id is None:
        raise HostedProjectionError(
            "HOSTED_GRAPH_INVALID",
            "a non-empty hosted graph requires a snapshot identity")
    return {"snapshot_id": snapshot_id, "campaign_digest": graph_campaign,
            "records": records, "pages": pages}


def fetch_whole_proof_rows(origin: str, *, timeout: int = 30,
                           campaign_digest: str | None = None) -> list[dict[str, Any]]:
    """Page the public results behind published whole-proof experiments (internal #343).

    The Worker serves those of one graph (internal #461): ``campaign_digest`` names it, and
    without it the default graph's. The page carries no graph identity, so a Worker
    that ignores the parameter returns another graph's results, which then fail
    closed when that graph's experiments are bound.

    Every row is validated (digest recomputed, contract in the frontier history) before
    it is returned; a malformed page, cursor or row fails closed."""
    from .whole_proof_graph import WholeProofResultError, graph_result

    origin = origin.rstrip("/")
    rows: list[dict[str, Any]] = []
    cursor, pages = 0, 0
    while True:
        request = urllib.request.Request(
            f"{origin}/api/participation/internal/graph-results?cursor={cursor}"
            + ("" if campaign_digest is None else f"&campaign_digest={campaign_digest}"),
            headers={"Accept": "application/json", "User-Agent": USER_AGENT})
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                raw = response.read(4_194_305)
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise HostedProjectionError(
                "HOSTED_TRANSPORT_FAILURE", "whole-proof results request failed") from exc
        pages += 1
        try:
            page = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError, RecursionError) as exc:
            raise HostedProjectionError(
                "WHOLE_PROOF_RESULTS_INVALID", "whole-proof results page is not JSON") from exc
        if (len(raw) > 4_194_304 or pages > 1000 or not isinstance(page, dict)
                or page.get("schema_version") != 1 or not isinstance(page.get("rows"), list)):
            raise HostedProjectionError(
                "WHOLE_PROOF_RESULTS_INVALID", "unexpected whole-proof results page")
        for row in page["rows"]:
            try:
                graph_result(row)
            except WholeProofResultError as exc:
                raise HostedProjectionError("WHOLE_PROOF_RESULTS_INVALID", str(exc)) from exc
            rows.append(row)
        next_cursor = page.get("next_cursor")
        if next_cursor is None:
            break
        if type(next_cursor) is not int or next_cursor <= cursor:
            raise HostedProjectionError(
                "WHOLE_PROOF_RESULTS_INVALID", "invalid whole-proof results cursor")
        cursor = next_cursor
    if len({row["job_id"] for row in rows}) != len(rows):
        raise HostedProjectionError("WHOLE_PROOF_RESULTS_INVALID", "a job is served twice")
    return rows


def reconstruct_record(hosted: dict[str, Any], *, sequence: int,
                       campaign: dict[str, Any],
                       identity_map: dict[str, str]) -> dict[str, Any]:
    """Rebuild one canonical research record from a hosted record.

    The hosted record_json is the canonical record the maintainer bridge
    published (built by remote_maintain.build_admitted_record). The adapter
    re-sequences it into the retained graph, remaps parent references to
    the recomputed record ids, and recomputes the record identity.
    """
    body = hosted.get("record", hosted)
    if not isinstance(body, dict):
        raise HostedProjectionError("HOSTED_RECORD_INVALID",
                                    "hosted record body is not an object")
    # The record keeps its own schema version: rebuilding a v2 record as v1
    # would give it a valid v1 identity under weaker rules.
    version = body.get("schema_version")
    if version is None:  # the hosted feed may omit it for v1, as before
        version = GRAPH_SCHEMA_VERSION
    if type(version) is not int or version not in (1, 2):
        raise HostedProjectionError("HOSTED_RECORD_INVALID",
                                    f"unsupported hosted schema_version "
                                    f"{body.get('schema_version')!r}")
    if body.get("campaign_digest") != campaign_digest(campaign):
        raise HostedProjectionError(
            "CAMPAIGN_MISMATCH",
            "hosted record campaign does not match the projection campaign")
    # An array or object here must be a typed rejection, never a TypeError.
    if not _one_of(body.get("record_type"), RECORD_TYPES_V2 if version == 2 else RECORD_TYPES):
        raise HostedProjectionError(
            "RECORD_TYPE_INVALID",
            f"hosted record kind {body.get('record_type')!r} is not a "
            f"canonical research record type; refusing to coerce it")
    record: dict[str, Any] = {
        "schema_version": version,
        "sequence": sequence,
        "record_id": "",
        "campaign_id": campaign["campaign_id"],
        "campaign_digest": campaign_digest(campaign),
    }
    for field in _PASSTHROUGH_FIELDS:
        record[field] = body.get(field)
    # v2-only field: carried only when present, so a missing or extra key
    # reaches the canonical validator instead of being reshaped here.
    if "biomes" in body:
        record["biomes"] = body["biomes"]
    parents: list[dict[str, Any]] = []
    for edge in body.get("parents", []):
        if not isinstance(edge, dict) or not isinstance(edge.get("record_id"), str):
            raise HostedProjectionError("HOSTED_RECORD_INVALID",
                                        "hosted parent edge is malformed")
        mapped = identity_map.get(edge["record_id"], edge["record_id"])
        mapped_edge = {"edge_type": edge.get("edge_type", "DERIVED_FROM"),
                       "record_id": mapped}
        # Carry the note only when the hosted edge has one, so the canonical
        # validator rejects a v1 edge with a note or a v2 edge without one
        # instead of this adapter silently reshaping either.
        if "note" in edge:
            mapped_edge["note"] = edge["note"]
        parents.append(mapped_edge)
    record["parents"] = parents
    payload = body.get("payload")
    if isinstance(payload, dict):
        payload = dict(payload)
        for field in _PAYLOAD_IDENTITY_FIELDS:
            if isinstance(payload.get(field), str):
                payload[field] = identity_map.get(payload[field], payload[field])
        claims = payload.get("external_claims")
        if isinstance(claims, list):
            payload["external_claims"] = [
                {**claim, "source_record_id": identity_map.get(
                    claim["source_record_id"], claim["source_record_id"])}
                if isinstance(claim, dict) and isinstance(claim.get("source_record_id"), str)
                else claim
                for claim in claims
            ]
        record["payload"] = payload
    record["record_id"] = research_record_id(record)
    return record


def load_import_state(path: Path) -> dict[str, Any]:
    """The durable hosted→retained import ledger (incremental refreshes).

    Repeated refreshes must not re-append already-imported hosted records:
    re-sequencing changes record ids, so a replayed prefix would duplicate
    work and violate graph timestamp monotonicity. The sidecar maps each
    imported hosted record id to its retained canonical id and snapshot.
    """
    if not path.is_file():
        return {"schema_version": IMPORT_STATE_SCHEMA, "imports": {},
                "records": [], "snapshot_id": None}
    try:
        if path.is_symlink() or path.stat().st_size > MAX_IMPORT_STATE_BYTES:
            raise HostedProjectionError(
                "IMPORT_STATE_INVALID",
                "hosted import state is not a bounded regular file")
        raw = path.read_bytes()
        state = json.loads(raw.decode("utf-8"))
    except HostedProjectionError:
        raise
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HostedProjectionError("IMPORT_STATE_INVALID",
                                    "hosted import state is unreadable") from exc
    if not isinstance(state, dict) \
            or set(state) != {"schema_version", "imports", "records", "snapshot_id"} \
            or state.get("schema_version") != IMPORT_STATE_SCHEMA \
            or not isinstance(state.get("imports"), dict) \
            or not isinstance(state.get("records"), list) \
            or (state.get("snapshot_id") is not None and not DIGEST_RE.fullmatch(
                str(state.get("snapshot_id")))) \
            or any(not isinstance(source, str)
                   or not source.startswith("rgr1_")
                   or not DIGEST_RE.fullmatch(source.removeprefix("rgr1_"))
                   or not isinstance(retained, str)
                   or not retained.startswith("rgr1_")
                   or not DIGEST_RE.fullmatch(retained.removeprefix("rgr1_"))
                   for source, retained in state.get("imports", {}).items()) \
            or len(set(state.get("imports", {}).values())) != len(
                state.get("imports", {})):
        raise HostedProjectionError("IMPORT_STATE_INVALID",
                                    "hosted import state has an unexpected shape")
    return state


def validate_import_state(existing: list[dict[str, Any]],
                          state: dict[str, Any]) -> None:
    """Refuse a graph/ledger pair interrupted between its two atomic writes.

    The public projection starts empty and is hosted-only. Therefore every
    retained record must have exactly one source identity in the sidecar and
    every sidecar target must exist in the retained graph.
    """
    retained = [record.get("record_id") for record in existing]
    imported = list(state.get("imports", {}).values())
    authoritative = [record.get("record_id")
                     for record in state.get("records", [])
                     if isinstance(record, dict)]
    if len(authoritative) != len(state.get("records", [])) \
            or len(retained) != len(set(retained)) \
            or retained != authoritative \
            or set(retained) != set(imported):
        raise HostedProjectionError(
            "IMPORT_STATE_INCONSISTENT",
            "retained graph and hosted import state do not describe the same records")
    if imported and state.get("snapshot_id") is None:
        raise HostedProjectionError(
            "IMPORT_STATE_INCONSISTENT",
            "non-empty hosted import state is missing its snapshot identity")


def recover_research_graph(path: Path, state: dict[str, Any], *,
                           campaign: dict[str, Any],
                           results: list[dict[str, Any]],
                           repair: bool = True) -> list[dict[str, Any]]:
    """Finish a state-first projection commit after interruption.

    The state artifact is authoritative and contains the complete canonical
    record list. The graph is a derived projection: if it is absent or still
    contains the previous generation, reconstruct it from validated state.
    """
    authoritative = state["records"]
    try:
        validate_research_graph(authoritative, campaign, results)
    except ResearchGraphError as exc:
        raise HostedProjectionError(
            "IMPORT_STATE_INVALID",
            "authoritative hosted projection records failed canonical validation") from exc
    existing: list[dict[str, Any]] = []
    try:
        if path.is_file() and path.stat().st_size > 0:
            existing = load_research_graph(path, campaign, results)
    except (OSError, ResearchGraphError) as exc:
        raise HostedProjectionError(
            "IMPORT_STATE_INCONSISTENT",
            "retained graph cannot be reconciled with hosted import state") from exc
    if not repair:
        if existing != authoritative:
            raise HostedProjectionError(
                "IMPORT_STATE_RECOVERY_REQUIRED",
                "retained graph differs from authoritative import state")
        validate_import_state(existing, state)
        return existing
    if existing and not authoritative:
        raise HostedProjectionError(
            "IMPORT_STATE_INCONSISTENT",
            "empty import state cannot replace a non-empty retained graph")
    if existing != authoritative:
        write_research_graph(path, authoritative)
        existing = (load_research_graph(path, campaign, results)
                    if authoritative else [])
    validate_import_state(existing, state)
    return existing


def import_hosted_graph(origin: str, *, campaign: dict[str, Any],
                        existing: list[dict[str, Any]],
                        results: list[dict[str, Any]],
                        imported: dict[str, str] | None = None) -> dict[str, Any]:
    """Fetch, reconstruct, merge, and validate. Returns the merged records,
    the updated hosted→retained identity map, and the snapshot identity;
    writes nothing. Only hosted records not already in `imported` are
    appended, so repeated refreshes are incremental and idempotent. Records
    from the first experiment or reproduction whose attempt is not retained
    onwards are held and reported in `held`, not imported."""
    expected_campaign = campaign_digest(campaign)
    hosted = fetch_hosted_graph(origin, campaign_digest=expected_campaign)
    prior: dict[str, str] = dict(imported or {})
    if (hosted["records"] or prior) \
            and hosted["campaign_digest"] != expected_campaign:
        raise HostedProjectionError(
            "CAMPAIGN_MISMATCH",
            "the hosted publication campaign differs from the projection "
            "campaign; the site cannot mix campaigns")

    # Validate the hosted graph before re-sequencing changes its identities.
    # Otherwise corrupt content can be silently blessed with a new record id.
    source_records: list[dict[str, Any]] = []
    source_ids: list[str] = []
    for item in hosted["records"]:
        body = item.get("record", item)
        source_id = item.get("record_id")
        if not isinstance(body, dict) or not isinstance(source_id, str) \
                or body.get("record_id") != source_id:
            raise HostedProjectionError(
                "HOSTED_RECORD_INVALID",
                "hosted wrapper and canonical record identities differ")
        source_records.append(body)
        source_ids.append(source_id)
    if len(source_ids) != len(set(source_ids)):
        raise HostedProjectionError(
            "HOSTED_RECORD_INVALID", "hosted record identities are not unique")
    if not set(prior).issubset(source_ids):
        raise HostedProjectionError(
            "HOSTED_HISTORY_ROLLBACK",
            "hosted snapshot omits records retained by the prior import state")

    # An experiment or reproduction binds an evaluator attempt, which must be
    # retained here before the record can be. Import the longest prefix that
    # ends before the first such record whose attempt is not retained, and
    # hold everything from it on: records stay in hosted order (prior imports
    # are a prefix and graph timestamps are ordered), so nothing published
    # after a held record can be imported ahead of it. Held records are not
    # trusted or written; the prefix is still validated in full below. Only a
    # well-formed attempt binding that is genuinely absent is held: a
    # malformed one fails the whole import here rather than hiding the record.
    retained_attempts = {result.get("attempt_id") for result in results}
    cut = len(source_records)
    for index, body in enumerate(source_records):
        if body.get("record_type") not in {"EXPERIMENT", "REPRODUCTION"}:
            continue
        payload = body.get("payload")
        attempt_id = payload.get("attempt_id") if isinstance(payload, dict) else None
        if not isinstance(attempt_id, str) or SAFE_ID_RE.fullmatch(attempt_id) is None:
            raise HostedProjectionError(
                "HOSTED_RECORD_INVALID",
                "a hosted experiment or reproduction has a malformed attempt binding")
        if attempt_id not in retained_attempts:
            cut = index
            break
    held = None
    if cut < len(source_records):
        if prior.keys() & set(source_ids[cut:]):
            raise HostedProjectionError(
                "IMPORT_STATE_INCONSISTENT",
                "a previously imported record's attempt is no longer retained")
        held = {"count": len(source_records) - cut,
                "first_record_id": source_ids[cut],
                "reason_code": "ATTEMPT_NOT_RETAINED"}
    hosted_records = hosted["records"][:cut]
    source_records, source_ids = source_records[:cut], source_ids[:cut]
    try:
        validate_research_graph(source_records, campaign, results)
    except ResearchGraphError as exc:
        raise HostedProjectionError(
            "HOSTED_RECORD_INVALID",
            "hosted records failed canonical identity validation") from exc

    # The sidecar is evaluator-retained state, but it is still parsed input.
    # Authenticate every old mapping against the current hosted source bytes
    # and the complete retained record, rather than accepting self-consistent
    # source and target identifiers that could redirect later ancestry.
    existing_by_id = {record.get("record_id"): (index, record)
                      for index, record in enumerate(existing)}
    verified_prior: dict[str, str] = {}
    pending_seen = False
    for item in hosted_records:
        source_id = item["record_id"]
        if source_id not in prior:
            pending_seen = True
            continue
        if pending_seen:
            raise HostedProjectionError(
                "IMPORT_STATE_INCONSISTENT",
                "prior imports are not a prefix of hosted history")
        retained = existing_by_id.get(prior[source_id])
        if retained is None:
            raise HostedProjectionError(
                "IMPORT_STATE_INCONSISTENT",
                "prior import target is absent from the retained graph")
        sequence, retained_record = retained
        expected = reconstruct_record(item, sequence=sequence,
                                      campaign=campaign,
                                      identity_map=verified_prior)
        if expected != retained_record or expected["record_id"] != prior[source_id]:
            raise HostedProjectionError(
                "IMPORT_STATE_INCONSISTENT",
                "prior source mapping contradicts the retained record")
        verified_prior[source_id] = prior[source_id]

    pending = [record for record in hosted_records
               if record["record_id"] not in prior]
    if not pending:
        return {"merged": list(existing), "imported": 0,
                "identity_map": prior, "held": held,
                "snapshot_id": hosted["snapshot_id"], "pages": hosted["pages"]}
    # Seed the identity map with prior imports so parents and payload
    # identities reference the already-retained canonical records.
    identity_map: dict[str, str] = dict(verified_prior)
    merged = list(existing)
    for hosted_record in pending:
        sequence = len(merged)
        canonical = reconstruct_record(hosted_record, sequence=sequence,
                                       campaign=campaign,
                                       identity_map=identity_map)
        identity_map[hosted_record.get("record_id", canonical["record_id"])] = \
            canonical["record_id"]
        merged.append(canonical)
    try:
        validate_research_graph(merged, campaign, results)
    except ResearchGraphError as exc:
        raise HostedProjectionError(
            "MERGED_GRAPH_INVALID",
            f"the merged graph failed canonical validation: {exc}") from exc
    return {"merged": merged, "imported": len(pending),
            "identity_map": identity_map, "held": held,
            "snapshot_id": hosted["snapshot_id"], "pages": hosted["pages"]}


def encode_research_graph(records: list[dict[str, Any]]) -> bytes:
    """Encode a graph only when the canonical reader can consume it."""
    payload = b"".join(canonical_json_bytes(record) for record in records)
    if len(payload) > MAX_GRAPH_BYTES:
        raise HostedProjectionError("GRAPH_TOO_LARGE",
                                    "merged research graph exceeds the "
                                    f"canonical {MAX_GRAPH_BYTES}-byte limit")
    return payload


def write_research_graph(path: Path, records: list[dict[str, Any]]) -> None:
    """Atomically write the retained graph in its canonical line format."""
    payload = encode_research_graph(records)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    try:
        with temporary.open("xb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def write_import_state(path: Path, state: dict[str, Any]) -> None:
    """Atomically persist the authoritative hosted projection state.

    This state includes the complete retained record list. It is published
    before the derived graph file, so interruption between the two writes is
    recoverable by regenerating the graph from this artifact on the next run.
    """
    payload = json.dumps(state, sort_keys=True, indent=2) + "\n"
    if len(payload.encode("utf-8")) > MAX_IMPORT_STATE_BYTES:
        raise HostedProjectionError("IMPORT_STATE_INVALID",
                                    "hosted import state exceeds its byte limit")
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    try:
        with temporary.open("x") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)

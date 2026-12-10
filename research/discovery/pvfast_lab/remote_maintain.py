"""Maintainer admission bridge (CONTRACT §4): remote intake → Python graph
validation → hosted publication.

The Worker owns authentication and durable intake; this module owns the
admission decision workflow the operator runs locally: download retained
intake through the owner-side admin export, re-validate envelopes and
content digests, run the merged research core's graph validation over the
admitted record, and publish canonical public records + intake decisions
back through the maintainer-only routes. Graph admission never executes
code and never scores a candidate. Nothing here is reachable by
participant scopes.
"""
from __future__ import annotations

import json
import hashlib
import base64
import math
import re
import urllib.request
import urllib.parse
from pathlib import Path
from typing import Any

from .remote_client import USER_AGENT


class MaintainError(RuntimeError):
    def __init__(self, reason_code: str, detail: str) -> None:
        super().__init__(f"{reason_code}: {detail}")
        self.reason_code = reason_code


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    # Maintainer credentials must never follow even a same-origin redirect.
    def redirect_request(self, request, fp, code, msg, headers, newurl):  # noqa: ANN001
        return None


_AGENT_INSTANCE_ID = re.compile(r"agt_[0-9a-f]{32}")


def _retained_agent_instance(row: dict) -> str | None:
    version = row.get("identity_digest_version")
    exported = row.get("agent_instance_id")
    if version is None:
        if exported is not None:
            raise MaintainError(
                "INTAKE_INVALID", "legacy intake exports an agent identity"
            )
        return None
    if type(version) is not int or version != 2:
        raise MaintainError("INTAKE_INVALID", "unsupported identity digest version")
    grant_id = row.get("grant_id")
    if not isinstance(grant_id, str) or not grant_id or len(grant_id) > 128:
        raise MaintainError("INTAKE_INVALID", "retained grant identity is invalid")
    if not isinstance(exported, str) or _AGENT_INSTANCE_ID.fullmatch(exported) is None:
        raise MaintainError("INTAKE_INVALID", "exported agent identity is invalid")
    digest = hashlib.sha256(
        b"provably.fast/agent-instance/v1\0" + grant_id.encode("utf-8")
    ).hexdigest()
    expected = f"agt_{digest[:32]}"
    if exported != expected:
        raise MaintainError("INTAKE_INVALID", "exported agent identity does not match grant")
    return exported


def _request(origin: str, method: str, path: str, *, token: str,
             body: dict[str, Any] | None = None) -> dict[str, Any]:
    request = urllib.request.Request(
        f"{origin}{path}", method=method,
        headers={"X-Maintainer-Token": token, "User-Agent": USER_AGENT,
                 **({} if body is None else {"Content-Type": "application/json"})},
        data=None if body is None else json.dumps(body).encode())
    try:
        with urllib.request.build_opener(_NoRedirect).open(
            request, timeout=30
        ) as response:
            return json.loads(response.read(1_048_577))
    except urllib.error.HTTPError as exc:
        raw = exc.read(4096)
        try:
            code = json.loads(raw).get("error", {}).get("code", f"HTTP_{exc.code}")
        except json.JSONDecodeError:
            code = f"HTTP_{exc.code}"
        raise MaintainError(code, "admin route refused the request") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        # DNS, connection, TLS and timeout faults are infrastructure results,
        # never a decision about the intake being processed.
        raise MaintainError("TRANSPORT_FAILURE", "admin route was unreachable") from exc
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise MaintainError("RESPONSE_INVALID", "admin route returned malformed JSON") from exc


def export_intake(origin: str, token: str, *, kind: str, cursor: int = 0) -> list[dict]:
    rows: list[dict] = []
    seen_cursors = {cursor}
    while True:
        report = _request(origin, "GET",
                          f"/api/participation/admin/export?kind={kind}&cursor={cursor}",
                          token=token)
        if report.get("kind") != kind or not isinstance(report.get("rows"), list):
            raise MaintainError("INTAKE_INVALID", "unexpected export shape")
        page = report["rows"]
        rows.extend(page)
        next_cursor = report.get("next_cursor")
        if next_cursor is None:
            break
        if (not isinstance(next_cursor, int) or next_cursor <= cursor
                or next_cursor in seen_cursors):
            raise MaintainError("INTAKE_INVALID", "invalid export cursor")
        seen_cursors.add(next_cursor)
        cursor = next_cursor
    for row in rows:
        agent_instance_id = _retained_agent_instance(row)
        if kind == "proposal":
            body = row.get("body")
            try:
                row["proposal_body"] = json.loads(body)
            except (json.JSONDecodeError, TypeError) as exc:
                raise MaintainError("INTAKE_INVALID", "proposal body is not JSON") from exc
            if not isinstance(row["proposal_body"], dict):
                raise MaintainError("INTAKE_INVALID", "proposal body is not an object")
            if agent_instance_id is None:
                if "agent_instance_id" in row["proposal_body"]:
                    raise MaintainError(
                        "INTAKE_INVALID", "legacy proposal contains an agent identity"
                    )
            elif row["proposal_body"].get("agent_instance_id") != agent_instance_id:
                raise MaintainError(
                    "INTAKE_INVALID", "proposal agent identity does not match grant"
                )
            envelope = {
                "campaign_digest": row.get("campaign_digest"),
                "graph_snapshot_id": row.get("snapshot_id"),
                "record": row["proposal_body"],
            }
            # Mirrors the Worker: a placed proposal's digest covers the
            # placement; unplaced and legacy rows keep the original form.
            if row.get("placement") is not None:
                envelope["placement"] = row["placement"]
            encoded = json.dumps(
                envelope, ensure_ascii=False, separators=(",", ":")
            ).encode()
            if hashlib.sha256(encoded).hexdigest() != row.get("body_digest"):
                raise MaintainError("INTAKE_INVALID", "proposal envelope digest mismatch")
        else:
            try:
                patch = base64.b64decode(row.get("patch_base64", ""), validate=True)
            except (ValueError, TypeError) as exc:
                raise MaintainError("INTAKE_INVALID", "submission patch encoding is invalid") from exc
            if hashlib.sha256(patch).hexdigest() != row.get("patch_digest"):
                raise MaintainError("INTAKE_INVALID", "submission patch digest mismatch")
            try:
                changed_paths = json.loads(row.get("changed_paths"))
                parents = json.loads(row.get("parents"))
            except (json.JSONDecodeError, TypeError) as exc:
                raise MaintainError(
                    "INTAKE_INVALID", "submission envelope contains invalid JSON"
                ) from exc
            envelope = {
                "campaign_digest": row.get("campaign_digest"),
                "proposal_id": row.get("proposal_id"),
                "patch_digest": row.get("patch_digest"),
                "changed_paths": changed_paths,
                "parents": parents,
            }
            if agent_instance_id is not None:
                envelope["agent_instance_id"] = agent_instance_id
            envelope["agent"] = row.get("agent_label")
            envelope["model"] = row.get("model_label")
            encoded = json.dumps(
                envelope, ensure_ascii=False, separators=(",", ":")
            ).encode()
            if hashlib.sha256(encoded).hexdigest() != row.get("request_digest"):
                raise MaintainError(
                    "INTAKE_INVALID", "submission envelope digest mismatch"
                )
            row["patch_bytes"] = patch
            row["changed_paths_list"] = changed_paths
            row["parents_list"] = parents
    return rows


def decide(origin: str, token: str, *, kind: str, intake_id: str, admit: bool,
           record_id: str | None = None, reason: str | None = None) -> dict:
    return _request(origin, "POST", "/api/participation/admin/decision", token=token,
                    body={"kind": kind, "id": intake_id, "admit": admit,
                          "record_id": record_id, "reason": reason})


def publish_records(origin: str, token: str, *, campaign_digest: str,
                    expected_snapshot_id: str | None,
                    records: list[dict]) -> dict:
    return _request(origin, "POST", "/api/participation/admin/publish", token=token,
                    body={"campaign_digest": campaign_digest,
                          "expected_snapshot_id": expected_snapshot_id,
                          "records": records})


def export_terminal_results(origin: str, token: str) -> list[dict[str, Any]]:
    """Export and independently validate proposal-linked terminal results.

    The Worker supplies only result rows committed by the evaluator state
    machine. Hosted result content is intentionally a smaller public schema
    than the private evaluator result, so this boundary validates that exact
    schema and maps only graph-relevant, server-owned fields into the research
    graph's attempt binding.
    """
    rows: list[dict[str, Any]] = []
    cursor = 0
    seen_cursors = {cursor}
    while True:
        report = _request(
            origin, "GET",
            f"/api/participation/admin/export?kind=result&cursor={cursor}",
            token=token,
        )
        if report.get("kind") != "result" or not isinstance(report.get("rows"), list):
            raise MaintainError("INTAKE_INVALID", "unexpected result export shape")
        rows.extend(report["rows"])
        next_cursor = report.get("next_cursor")
        if next_cursor is None:
            break
        if (not isinstance(next_cursor, int) or next_cursor <= cursor
                or next_cursor in seen_cursors):
            raise MaintainError("INTAKE_INVALID", "invalid result export cursor")
        seen_cursors.add(next_cursor)
        cursor = next_cursor

    for row in rows:
        required = {
            "sequence", "submission_id", "subject", "campaign_digest", "proposal_id",
            "submission_state", "model_label", "proposal_record_id", "job_id",
            "proposal_admitted_at", "attempt_created_at", "evaluation_state",
            "result_digest", "result_json", "evaluated_at", "submitter_note",
        }
        if not isinstance(row, dict) or set(row) != required:
            raise MaintainError("INTAKE_INVALID", "terminal result export keys mismatch")
        raw_result = row["result_json"]
        try:
            result = json.loads(raw_result)
        except (TypeError, json.JSONDecodeError) as exc:
            raise MaintainError("INTAKE_INVALID", "terminal result is invalid") from exc
        result_keys = {
            "schema_version", "truth_label", "job_id", "submission_id",
            "campaign_id", "campaign_digest", "patch_digest", "status",
            "reason_code", "result_record_digest", "changed_paths", "agent",
            "measurement", "gates", "provenance",
        }
        if not isinstance(result, dict) or set(result) != result_keys:
            raise MaintainError("INTAKE_INVALID", "terminal result schema mismatch")
        submission_id = row["submission_id"]
        if not isinstance(submission_id, str) or _SAFE_ID.fullmatch(submission_id) is None:
            raise MaintainError("INTAKE_INVALID", "terminal result submission id is invalid")
        expected_agent = "hosted-agent-" + hashlib.sha256(
            submission_id.encode("ascii")
        ).hexdigest()[:24]
        expected_model = row["model_label"] or "self-reported model unavailable"
        agent = result.get("agent")
        measurement = result.get("measurement")
        result_digest = row["result_digest"]
        result_record_digest = result.get("result_record_digest")
        attempt_created_at = row["attempt_created_at"]
        proposal_admitted_at = row["proposal_admitted_at"]
        if (
            not isinstance(raw_result, str)
            or not isinstance(result_digest, str)
            or re.fullmatch(r"[0-9a-f]{64}", result_digest) is None
            or hashlib.sha256(raw_result.encode("utf-8")).hexdigest() != result_digest
            or result.get("schema_version") != 1
            or result.get("truth_label") != "EVALUATOR_OWNED_RESEARCH_RESULT"
            or result.get("job_id") != row["job_id"]
            or result.get("submission_id") != submission_id
            or row["evaluation_state"] not in {"RESEARCH_CANDIDATE", "VALID_NOT_FASTER"}
            or result.get("status") != row["evaluation_state"]
            or result.get("campaign_digest") != row["campaign_digest"]
            or not isinstance(result_record_digest, str)
            or re.fullmatch(r"[0-9a-f]{64}", result_record_digest) is None
            or not isinstance(agent, dict)
            or set(agent) != {"label", "model", "authority"}
            or agent.get("model") != expected_model
            or agent.get("authority") != "SELF_REPORTED"
            or not isinstance(measurement, dict)
            or measurement.get("stable") is not True
            or not isinstance(measurement.get("metric"), str)
            or type(measurement.get("speedup")) not in {int, float}
            or not math.isfinite(float(measurement.get("speedup", 0)))
            or float(measurement.get("speedup", 0)) <= 0
            or type(attempt_created_at) is not int
            or type(proposal_admitted_at) is not int
            or attempt_created_at <= proposal_admitted_at
            or not isinstance(row["proposal_id"], str)
            or _SAFE_ID.fullmatch(row["proposal_id"]) is None
            or not isinstance(row["proposal_record_id"], str)
            or re.fullmatch(r"rgr1_[0-9a-f]{64}", row["proposal_record_id"]) is None
            or not (row["submitter_note"] is None or isinstance(row["submitter_note"], str))
        ):
            raise MaintainError("INTAKE_INVALID", "terminal result binding mismatch")
        row["contributor"] = _contributor(row["subject"])
        import datetime
        created_at = datetime.datetime.fromtimestamp(
            attempt_created_at / 1000, tz=datetime.timezone.utc
        ).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        row["result"] = {
            "attempt_id": result["job_id"],
            "created_at": created_at,
            "campaign_id": result["campaign_id"],
            "campaign_digest": result["campaign_digest"],
            "candidate_id": "hosted-submission-" + hashlib.sha256(
                submission_id.encode("ascii")
            ).hexdigest()[:24],
            "agent_id": expected_agent,
            "agent_model": expected_model,
            "patch_digest": result["patch_digest"],
            "status": result["status"],
            "reason_code": result["reason_code"],
            "record_digest": result_record_digest,
            "measurement": measurement,
        }
    return rows


def export_attribution_bundle(
    origin: str, token: str, *, submission_id: str
) -> dict[str, Any]:
    # Keep validation, the fixed target and _NoRedirect coupled: this token may
    # be transmitted only directly to the exact production HTTPS origin.
    try:
        parsed = urllib.parse.urlsplit(origin)
        port = parsed.port
    except ValueError as exc:
        raise MaintainError(
            "ORIGIN_INVALID", "attribution export requires https://provably.fast"
        ) from exc
    if (
        parsed.scheme != "https"
        or parsed.hostname != "provably.fast"
        or port is not None
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
    ):
        raise MaintainError(
            "ORIGIN_INVALID", "attribution export requires https://provably.fast"
        )
    if (
        not isinstance(submission_id, str)
        or not submission_id
        or len(submission_id) > 128
        or not all(character.isascii() and (character.isalnum() or character in "_-")
                   for character in submission_id)
    ):
        raise MaintainError("REQUEST_INVALID", "submission id is invalid")
    return _request(
        "https://provably.fast",
        "GET",
        "/api/participation/admin/attribution?submission_id="
        + urllib.parse.quote(submission_id, safe=""),
        token=token,
    )


# Identity is server-derived (internal #345): a retained proposal body that names any of
# these is refused, whatever the Worker's intake did when it was stored.
_IDENTITY_FIELDS = ("author", "contributor", "provenance", "instance_id")
_MODEL_TEXT = re.compile(r"[A-Za-z0-9][A-Za-z0-9 .:_/+~-]{0,127}")


def _contributor(subject: Any) -> str:
    if not isinstance(subject, str) or not subject.isascii() or not subject.isdigit() \
            or subject.startswith("0") or len(subject) > 16:
        raise MaintainError("INTAKE_INVALID", "owner identity is invalid")
    return f"github-{subject}"


def _self_reported(value: Any) -> dict[str, str] | None:
    # ponytail: a label outside the bounded model-text format is dropped, not
    # rejected; it is self-reported display text and never binds evidence.
    if not isinstance(value, str) or _MODEL_TEXT.fullmatch(value) is None:
        return None
    return {"value": value, "assurance": "SELF_REPORTED"}


def typed_parents(raw: Any) -> list[dict]:
    """Proposal parents as graph edges (internal #346): a bare ID is ``DERIVED_FROM``.

    The Worker applies the same mapping when it binds an admitted record to
    its proposal, so both sides must agree; the graph validator judges the
    edge types.
    """
    if not isinstance(raw, list):
        raise MaintainError("INTAKE_INVALID", "proposal parents are invalid")
    edges = []
    for parent in raw:
        if isinstance(parent, str):
            parent = {"edge_type": "DERIVED_FROM", "record_id": parent}
        if (not isinstance(parent, dict)
                or not {"edge_type", "record_id"} <= parent.keys() <= {"edge_type", "record_id", "note"}):
            raise MaintainError("INTAKE_INVALID", "proposal parent is invalid")
        edges.append({"edge_type": parent["edge_type"], "record_id": parent["record_id"],
                      "note": parent.get("note")})
    return edges


def proposal_biomes(proposal_body: dict, parents: list[dict], existing_records: list[dict],
                    active_biomes: frozenset[str] | set[str],
                    record_type: str = "LEAD") -> list[str]:
    """A proposal's biome tags (internal #350), checked against the map ledger.

    The contributor's own ``biomes`` when sent; otherwise a combination lead
    takes the union of what it combines (``combination_default_biomes``,
    refused over the cap). Every tag must be ACTIVE in ``active_biomes``,
    the admitter's map ledger: unknown, pending and retired are refused. The
    Worker binds ``admit-lead`` to the same list. Shape is left to the graph
    validator, so an unsorted or duplicated list is refused there.
    """
    from .research_graph import BiomeCapError, combination_default_biomes

    if "biomes" in proposal_body:
        biomes = proposal_body["biomes"]
        if not isinstance(biomes, list) or not all(isinstance(item, str) for item in biomes):
            raise MaintainError("INTAKE_INVALID", "proposal biomes are invalid")
    elif record_type != "LEAD":
        biomes = []
    else:
        try:
            biomes = combination_default_biomes(
                parents, {record["record_id"]: record for record in existing_records})
        except BiomeCapError as exc:
            # Only the cap; a dangling or malformed edge keeps its own refusal.
            raise MaintainError("BIOMES_OVER_CAP", str(exc)) from exc
    inactive = [biome for biome in biomes if biome not in active_biomes]
    if inactive:
        raise MaintainError("BIOME_NOT_ACTIVE",
                            f"biome tag is not ACTIVE on the map: {inactive[0]}")
    return biomes


def build_admitted_record(proposal: dict, *, campaign: dict, existing_records: list[dict],
                          results: list[dict], record_type: str = "LEAD",
                          payload: dict | None = None,
                          active_biomes: frozenset[str] | set[str] = frozenset()) -> dict:
    """Turn a validated remote proposal into a core-valid graph record.

    The Python research core owns semantics; this builder only assembles the
    canonical shape the merged validator expects and lets
    ``append_research_record`` (or ``validate_research_graph``) decide. The
    author is the campaign pseudonym bound to the authenticated submitter;
    submission ownership is never a claim of original invention.
    """
    from .research_graph import (
        campaign_digest, research_record_id, validate_research_graph,
    )

    proposal_body = proposal.get("proposal_body")
    if not isinstance(proposal_body, dict):
        raise MaintainError("INTAKE_INVALID", "proposal body is invalid")
    if any(key in proposal_body for key in _IDENTITY_FIELDS):
        raise MaintainError("IDENTITY_FIELD_FORBIDDEN", "proposal names a server-derived identity field")
    contributor = _contributor(proposal.get("subject"))
    parents = typed_parents(proposal_body.get("parents", []))
    biomes = proposal_biomes(proposal_body, parents, existing_records, active_biomes, record_type)
    model = proposal_body.get("model")
    instance_id = proposal_body.get("agent_instance_id")
    harness = proposal_body.get("agent")
    role = (
        "OPEN_EXPLORER"
        if isinstance(instance_id, str) or isinstance(harness, str)
        or isinstance(model, str)
        else "HUMAN"
    )
    if instance_id is not None and _AGENT_INSTANCE_ID.fullmatch(str(instance_id)) is None:
        raise MaintainError("INTAKE_INVALID", "proposal agent identity is invalid")
    if payload is None:
        payload = proposal_body.get("payload", {})
    if record_type == "LEAD" and isinstance(payload, dict):
        # v2 LEAD fields (internal #344). A v1 client sends neither; the defaults claim
        # nothing, so a parentless lead must say original (internal #346). A lead that
        # leaves out publication_reason gives none, as null does; lead e6266ef7
        # was refused for the missing key on 2026-10-09.
        payload = {"original": False, "external_claims": [], "publication_reason": None, **payload}
    timestamp = _now()
    record = {
        "schema_version": 2,
        "sequence": len(existing_records),
        "record_id": "",
        "author": {
            "contributor": contributor,
            "role": role,
            "provenance": {
                "instance_id": instance_id,
                "agent": None,
                "model": None if model is None else {"value": model, "assurance": "SELF_REPORTED"},
                "harness": _self_reported(harness),
            },
        },
        "biomes": biomes,
        "visibility": "CAMPAIGN",
        "island_id": None,
        "created_at": timestamp,
        "admitted_at": timestamp,
        "title": proposal_body.get("title", ""),
        "summary": proposal_body.get("summary", ""),
        "record_type": record_type,
        "parents": parents,
        "evidence_refs": [],
        "payload": payload,
        "campaign_id": campaign["campaign_id"],
        "campaign_digest": campaign_digest(campaign),
    }
    record["record_id"] = research_record_id(record)
    validate_research_graph([*existing_records, record], campaign, results)
    return record


_SOURCE_PROPOSAL_KEYS = {"id", "title", "authors", "relevance"}
_SNAPSHOT_DIR = "source-snapshots"
# Crossref and arXiv are hosts the evaluator chose, so their outage is not the
# proposer's fault and the proposal waits for the next cycle. A URL's host is
# the proposer's choice: its failure stays final, or a host that never answers
# would cost every cycle a full fetch deadline.
_RETRIED_SCHEMES = {"DOI", "ARXIV"}


class SourceDeferred(MaintainError):
    """A SOURCE fetch failed for a reason outside the proposal; the proposal
    stays PROPOSED and the next admission cycle retries it."""


def _source_refusal(code: str, detail: str) -> MaintainError:
    # The code stays in the recorded rejection reason, which _reason keeps.
    return MaintainError(code, f"{code}: {detail}")


def _snapshot_problem(record: dict, snapshot_dir: Path) -> str | None:
    """A retained SOURCE may publish only while the bytes behind its digest
    are still held and still hash to it. None when nothing is wrong."""
    payload = record.get("payload")
    if record.get("record_type") != "SOURCE" or payload["digest_basis"] == "COMMIT_ID":
        return None
    digest = payload["snapshot_digest"]  # validated: 64 hex, a safe file name
    try:
        held = (snapshot_dir / digest).read_bytes()
    except OSError:
        return "SOURCE_SNAPSHOT_MISSING"
    return None if hashlib.sha256(held).hexdigest() == digest else "SOURCE_SNAPSHOT_MISMATCH"


def build_source_record(proposal: dict, *, campaign: dict, existing_records: list[dict],
                        results: list[dict], snapshot_dir: Path,
                        fetcher: Any = None,
                        active_biomes: frozenset[str] | set[str] = frozenset()) -> dict:
    """Admit a SOURCE proposal (internal #348) with an evaluator-derived snapshot.

    The proposer names the source and says why it matters; the admitter fetches
    it, derives ``snapshot_digest`` and ``digest_basis`` itself, and retains
    the snapshot bytes before the record exists. A client-supplied digest is
    refused, never compared. DOI and arXiv titles and authors come from the
    metadata record; for a URL or commit they are the proposer's, and a
    missing payload title falls back to the record title.
    """
    from . import source_snapshot
    from .research_graph import DIGEST_BASIS_BY_SCHEME, source_key

    body = proposal.get("proposal_body")
    payload = body.get("payload") if isinstance(body, dict) else None
    if not isinstance(payload, dict):
        raise MaintainError("INTAKE_INVALID", "source proposal payload is invalid")
    if {"snapshot_digest", "digest_basis"} & payload.keys():
        raise _source_refusal("SOURCE_DIGEST_FORBIDDEN", "the evaluator derives the snapshot digest")
    if not payload.keys() <= _SOURCE_PROPOSAL_KEYS or body.get("parents"):
        raise MaintainError("INTAKE_INVALID", "source proposal has unknown fields or parents")
    source_id = payload.get("id")
    if (not isinstance(source_id, dict) or set(source_id) != {"scheme", "value"}
            or not all(isinstance(source_id[key], str) for key in source_id)):
        raise MaintainError("INTAKE_INVALID", "source identifier is invalid")
    key = source_key(source_id)
    for prior in existing_records:
        if prior["record_type"] == "SOURCE" and source_key(prior["payload"]["id"]) == key:
            raise _source_refusal("SOURCE_EXISTS", f"cite the existing {prior['record_id']}")
    try:
        snap = source_snapshot.snapshot(source_id["scheme"], source_id["value"],
                                        **({} if fetcher is None else {"fetcher": fetcher}))
    except source_snapshot.SourceError as exc:
        detail = str(exc).split(": ", 1)[-1]
        if exc.transient and source_id["scheme"] in _RETRIED_SCHEMES:
            raise SourceDeferred(exc.reason_code, f"{exc.reason_code}: {detail}") from exc
        raise _source_refusal(exc.reason_code, detail) from exc
    record = build_admitted_record(
        proposal, campaign=campaign, existing_records=existing_records, results=results,
        record_type="SOURCE", active_biomes=active_biomes, payload={
            "id": {"scheme": source_id["scheme"], "value": source_id["value"]},
            # Intake makes the payload title optional; the record title stands in.
            "title": snap.title or payload.get("title") or body.get("title"),
            "authors": snap.authors if snap.authors is not None else payload.get("authors", []),
            "snapshot_digest": snap.digest,
            "digest_basis": DIGEST_BASIS_BY_SCHEME[source_id["scheme"]],
            "relevance": payload.get("relevance"),
        })
    if snap.retained is not None:
        # Content-addressed and written before admission, so every admitted
        # digest has its bytes on the evaluator; only the digest is public.
        snapshot_dir.mkdir(parents=True, exist_ok=True)
        _write_atomic(snapshot_dir / snap.digest, snap.retained)
    return record


def build_experiment_record(result_row: dict[str, Any], *, campaign: dict[str, Any],
                            existing_records: list[dict[str, Any]],
                            results: list[dict[str, Any]]) -> dict[str, Any]:
    """Build one evaluator-authored experiment over an admitted lead."""
    from .research_graph import make_research_record, record_biomes, validate_research_graph

    result = result_row["result"]
    lead_id = result_row["proposal_record_id"]
    lead = next((record for record in existing_records
                 if record.get("record_id") == lead_id), None)
    if lead is None or lead.get("record_type") != "LEAD":
        raise MaintainError("LEAD_NOT_ADMITTED", "terminal result has no admitted lead")
    status = result["status"]
    claim_edge = "SUPPORTS" if status == "RESEARCH_CANDIDATE" else "REFUTES"
    measurement = result["measurement"]
    speedup = measurement["speedup"]
    metric = measurement["metric"]
    floor = campaign["measurement"]["minimum_speedup"]
    if status == "RESEARCH_CANDIDATE":
        summary = "The evaluator measured a stable result that cleared the frozen floor."
        finding = (
            f"The evaluator measured {speedup:.4f}x on {metric}; "
            f"the frozen {floor:.4f}x improvement floor was cleared."
        )
    else:
        summary = "The change stayed valid but did not clear the frozen speedup floor."
        finding = (
            f"The evaluator measured {speedup:.4f}x on {metric}; "
            f"the frozen {floor:.4f}x improvement floor was not cleared."
        )
    title = f"Experiment: {lead['title']}"
    if len(title) > 160:
        title = title[:157].rstrip() + "..."
    timestamp = _now()
    record = make_research_record(
        campaign=campaign,
        sequence=len(existing_records),
        created_at=timestamp,
        admitted_at=timestamp,
        record_type="EXPERIMENT",
        title=title,
        summary=summary,
        author={"contributor": result_row["contributor"], "role": "OPEN_EXPLORER",
                "provenance": {
                    "instance_id": result["agent_id"], "agent": None,
                    "model": {"value": result["agent_model"], "assurance": "SELF_REPORTED"},
                    "harness": None,
                }},
        visibility="CAMPAIGN",
        island_id=None,
        parents=[
            {"edge_type": "TESTS", "record_id": lead_id, "note": None},
            {"edge_type": claim_edge, "record_id": lead_id, "note": None},
        ],
        evidence_refs=[{
            "kind": "ATTEMPT_RECORD", "digest": result["record_digest"],
            "label": "evaluator-owned terminal result",
        }],
        payload={
            "attempt_id": result["attempt_id"],
            "attempt_record_digest": result["record_digest"],
            "finding": finding,
            # The note the Worker will publish, so this pre-check validates
            # the text that actually goes public (internal #347).
            "submitter_note": result_row.get("submitter_note"),
        },
        schema_version=2,
        # Inherited, never chosen (internal #350): the Worker copies the lead's tags too.
        biomes=record_biomes(lead),
    )
    validate_research_graph([*existing_records, record], campaign, results)
    return record


def build_whole_proof_experiment_record(result_row: dict[str, Any], *, campaign: dict[str, Any],
                                        existing_records: list[dict[str, Any]],
                                        results: list[dict[str, Any]]) -> dict[str, Any]:
    """Build one evaluator-authored experiment for a whole-proof job over an admitted lead.

    The record stays in the research campaign; its attempt is the whole-proof result,
    which names the frontier contract it was measured under (internal #343).
    """
    from .research_graph import make_research_record, record_biomes, validate_research_graph
    from .whole_proof_graph import experiment_text, verdict

    result = result_row["result"]
    lead_id = result_row["proposal_record_id"]
    lead = next((record for record in existing_records
                 if record.get("record_id") == lead_id), None)
    if lead is None or lead.get("record_type") != "LEAD":
        raise MaintainError("LEAD_NOT_ADMITTED", "whole-proof result has no admitted lead")
    timestamp = _now()
    claim_edge = verdict(result, timestamp)
    summary, finding = experiment_text(result, timestamp)
    title = f"Experiment: {lead['title']}"
    if len(title) > 160:
        title = title[:157].rstrip() + "..."
    record = make_research_record(
        campaign=campaign, sequence=len(existing_records), created_at=timestamp,
        admitted_at=timestamp, record_type="EXPERIMENT", title=title, summary=summary,
        author={"contributor": result_row["contributor"], "role": "OPEN_EXPLORER",
                "provenance": {
                    "instance_id": result["agent_id"], "agent": None,
                    "model": {"value": result["agent_model"], "assurance": "SELF_REPORTED"},
                    "harness": None,
                }},
        visibility="CAMPAIGN", island_id=None,
        parents=[
            {"edge_type": "TESTS", "record_id": lead_id, "note": None},
            {"edge_type": claim_edge, "record_id": lead_id, "note": None},
        ],
        evidence_refs=[{
            "kind": "ATTEMPT_RECORD", "digest": result["record_digest"],
            "label": "evaluator-owned whole-proof result",
        }],
        payload={"attempt_id": result["attempt_id"],
                 "attempt_record_digest": result["record_digest"],
                 "finding": finding, "submitter_note": None},
        schema_version=2,
        biomes=record_biomes(lead),
    )
    validate_research_graph([*existing_records, record], campaign, results)
    return record


_WHOLE_PROOF_EXPORT_KEYS = {"job_id", "subject", "campaign_digest", "state", "reason_code",
                            "result_json", "result_digest", "created_at", "model_label",
                            "patch_digest", "proposal_record_id", "proposal_admitted_at"}


def export_whole_proof_candidates(origin: str, token: str, *, campaign_digest_hex: str
                                  ) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """(candidates, refused): measured whole-proof jobs that test an admitted lead and have
    no record yet, and the rows left for a human.

    Each row's evaluator result is checked the way the site import will check it, so a
    job the import would refuse is never published; one refused row never hides the
    rows after it. A malformed page still fails the whole export."""
    from .whole_proof_graph import ROW_KEYS, WholeProofResultError, graph_result

    rows: list[Any] = []
    cursor = 0
    while True:
        report = _request(
            origin, "GET", "/api/participation/admin/export?kind=whole-proof"
            f"&campaign_digest={campaign_digest_hex}&cursor={cursor}", token=token)
        if report.get("kind") != "whole-proof" or not isinstance(report.get("rows"), list):
            raise MaintainError("INTAKE_INVALID", "unexpected whole-proof export shape")
        rows.extend(report["rows"])
        next_cursor = report.get("next_cursor")
        if next_cursor is None:
            break
        if type(next_cursor) is not int or next_cursor <= cursor or len(rows) > 10_000:
            raise MaintainError("INTAKE_INVALID", "invalid whole-proof export cursor")
        cursor = next_cursor
    candidates: list[dict[str, Any]] = []
    refused: list[dict[str, str]] = []
    for row in rows:
        job = row.get("job_id") if isinstance(row, dict) else None
        label = job if isinstance(job, str) and _SAFE_ID.fullmatch(job) else "unidentified"
        try:
            if not isinstance(row, dict) or set(row) != _WHOLE_PROOF_EXPORT_KEYS:
                raise MaintainError("INTAKE_INVALID", "whole-proof export keys mismatch")
            try:
                result = graph_result({key: row[key] for key in ROW_KEYS})
            except WholeProofResultError as exc:
                raise MaintainError("INTAKE_INVALID", str(exc)) from exc
            if (not isinstance(row["proposal_record_id"], str)
                    or re.fullmatch(r"rgr1_[0-9a-f]{64}", row["proposal_record_id"]) is None
                    or type(row["proposal_admitted_at"]) is not int
                    or row["created_at"] <= row["proposal_admitted_at"]):
                raise MaintainError("INTAKE_INVALID", "whole-proof export lead binding mismatch")
            contributor = _contributor(row["subject"])
        except MaintainError as exc:
            refused.append({"id": label, "reason": _reason(exc)})
            continue
        candidates.append({"job_id": row["job_id"], "result_digest": row["result_digest"],
                           "result": result, "proposal_record_id": row["proposal_record_id"],
                           "contributor": contributor})
    return candidates, refused


def admit_pending_whole_proof(origin: str, token: str, *, campaign: dict[str, Any],
                              results: list[dict[str, Any]],
                              candidates: list[dict[str, Any]]) -> dict[str, Any]:
    """Publish TESTS plus SUPPORTS/REFUTES for measured whole-proof jobs (internal #343)."""
    from .hosted_projection import HostedProjectionError, fetch_hosted_graph
    from .research_graph import ResearchGraphError, campaign_digest, validate_research_graph

    digest = campaign_digest(campaign)
    try:
        hosted = fetch_hosted_graph(origin, campaign_digest=campaign_digest(campaign))
    except HostedProjectionError as exc:
        raise MaintainError(exc.reason_code, str(exc).split(": ", 1)[-1]) from exc
    existing = _hosted_bodies(hosted)
    attempts = list(results)
    try:
        validate_research_graph(existing, campaign, attempts)
    except ResearchGraphError as exc:
        raise MaintainError("HOSTED_RECORD_INVALID", str(exc)) from exc
    snapshot_id = hosted["snapshot_id"]
    report: dict[str, Any] = {"admitted": [], "left_for_human": [], "snapshot_id": snapshot_id}
    for row in candidates:
        try:
            # The Worker builds the record and owns its text and identity; this
            # pre-check runs the same binding through the canonical validator first.
            build_whole_proof_experiment_record(
                row, campaign=campaign, existing_records=existing,
                results=[*attempts, row["result"]])
        except (ResearchGraphError, MaintainError) as exc:
            report["left_for_human"].append({"id": row["job_id"], "reason": _reason(exc)})
            continue
        published = _request(
            origin, "POST", "/api/participation/admin/admit-whole-proof-experiment", token=token,
            body={"campaign_digest": digest, "expected_snapshot_id": snapshot_id,
                  "job_id": row["job_id"], "result_digest": row["result_digest"]})
        snapshot_id, record_id = published.get("snapshot_id"), published.get("record_id")
        if (not isinstance(snapshot_id, str) or re.fullmatch(r"[0-9a-f]{64}", snapshot_id) is None
                or not isinstance(record_id, str)
                or re.fullmatch(r"rgr1_[0-9a-f]{64}", record_id) is None):
            raise MaintainError("PUBLISH_INVALID", "whole-proof experiment response is invalid")
        attempts.append(row["result"])
        try:
            refreshed = fetch_hosted_graph(origin, campaign_digest=campaign_digest(campaign))
        except HostedProjectionError as exc:
            raise MaintainError(exc.reason_code, str(exc).split(": ", 1)[-1]) from exc
        if refreshed.get("snapshot_id") != snapshot_id:
            raise MaintainError("PUBLISH_INVALID", "whole-proof snapshot was not observable")
        existing = _hosted_bodies(refreshed)
        try:
            validate_research_graph(existing, campaign, attempts)
        except ResearchGraphError as exc:
            raise MaintainError("HOSTED_RECORD_INVALID", str(exc)) from exc
        if record_id not in {record["record_id"] for record in existing}:
            raise MaintainError("PUBLISH_INVALID", "whole-proof experiment was not observable")
        report["admitted"].append({"id": row["job_id"], "record_id": record_id,
                                   "status": row["result"]["status"]})
    report["snapshot_id"] = snapshot_id
    return report


def _commit_experiment(origin: str, token: str, *, campaign_digest_hex: str,
                       result_row: dict[str, Any],
                       snapshot_id: str | None) -> tuple[str, str]:
    published = _request(
        origin, "POST", "/api/participation/admin/admit-experiment", token=token,
        body={
            "campaign_digest": campaign_digest_hex,
            "expected_snapshot_id": snapshot_id,
            "submission_id": result_row["submission_id"],
            "result_digest": result_row["result_digest"],
        },
    )
    new_snapshot = published.get("snapshot_id")
    record_id = published.get("record_id")
    if (
        not isinstance(new_snapshot, str)
        or re.fullmatch(r"[0-9a-f]{64}", new_snapshot) is None
        or not isinstance(record_id, str)
        or re.fullmatch(r"rgr1_[0-9a-f]{64}", record_id) is None
    ):
        raise MaintainError("PUBLISH_INVALID", "experiment response identity is invalid")
    return new_snapshot, record_id


def admit_pending_experiments(origin: str, token: str, *, campaign: dict[str, Any],
                              results: list[dict[str, Any]],
                              result_rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Publish TESTS plus SUPPORTS/REFUTES edges for terminal valid results."""
    from .hosted_projection import HostedProjectionError, fetch_hosted_graph
    from .research_graph import ResearchGraphError, campaign_digest, validate_research_graph

    digest = campaign_digest(campaign)
    try:
        hosted = fetch_hosted_graph(origin, campaign_digest=campaign_digest(campaign))
    except HostedProjectionError as exc:
        raise MaintainError(exc.reason_code, str(exc).split(": ", 1)[-1]) from exc
    existing = _hosted_bodies(hosted)
    try:
        validate_research_graph(existing, campaign, results)
    except ResearchGraphError as exc:
        raise MaintainError("HOSTED_RECORD_INVALID", str(exc)) from exc
    snapshot_id = hosted["snapshot_id"]
    hosted_ids = {record["record_id"] for record in existing}
    report: dict[str, Any] = {"admitted": [], "left_for_human": [],
                              "snapshot_id": snapshot_id}
    for row in sorted(result_rows, key=lambda item: item["sequence"]):
        if row["campaign_digest"] != digest:
            report["left_for_human"].append({"id": row["submission_id"],
                                               "reason": "campaign mismatch"})
            continue
        if row["submission_state"] == "ADMITTED":
            continue
        if row["submission_state"] != "AWAITING_REVIEW":
            report["left_for_human"].append({"id": row["submission_id"],
                                               "reason": "submission state"})
            continue
        try:
            # Validate the same evidence/edge relationship locally before the
            # request. The Worker owns the final timestamp, prose template and
            # record identity so a maintainer-token caller cannot invent them.
            build_experiment_record(
                row, campaign=campaign, existing_records=existing, results=results,
            )
        except (ResearchGraphError, MaintainError) as exc:
            report["left_for_human"].append({"id": row["submission_id"],
                                               "reason": _reason(exc)})
            continue
        snapshot_id, record_id = _commit_experiment(
            origin, token, campaign_digest_hex=digest, result_row=row,
            snapshot_id=snapshot_id,
        )
        try:
            refreshed = fetch_hosted_graph(origin, campaign_digest=campaign_digest(campaign))
        except HostedProjectionError as exc:
            raise MaintainError(exc.reason_code, str(exc).split(": ", 1)[-1]) from exc
        if refreshed.get("snapshot_id") != snapshot_id:
            raise MaintainError("PUBLISH_INVALID", "experiment snapshot was not observable")
        existing = _hosted_bodies(refreshed)
        try:
            validate_research_graph(existing, campaign, results)
        except ResearchGraphError as exc:
            raise MaintainError("HOSTED_RECORD_INVALID", str(exc)) from exc
        hosted_ids = {record["record_id"] for record in existing}
        if record_id not in hosted_ids:
            raise MaintainError("PUBLISH_INVALID", "experiment record was not observable")
        report["admitted"].append({"id": row["submission_id"],
                                     "record_id": record_id,
                                     "status": row["evaluation_state"]})
    report["snapshot_id"] = snapshot_id
    return report


# --- Discussion records (internal #349) --------------------------------------------
#
# The Worker writes every DISCUSSION_* record itself from D1, so the
# maintainer never supplies an author, a parent, a digest or credit. This
# cycle only names what is waiting, has the Worker preview the exact records,
# runs them through the canonical validator against the live hosted graph and
# sends them back. The Worker rebuilds them from D1 and refuses any record
# whose body_digest or identity changed in between. Post content never
# reaches this host: the export and the preview carry ids and digests only.

_DISCUSSION_EXPORTS = ("discussion", "discussion-outcome")
_DISCUSSION_ORDER = {"DISCUSSION_THREAD": 0, "DISCUSSION_REPLY": 1, "DISCUSSION_OUTCOME": 2}
# Worker refusals about one post (services/auth/src/discussion.ts). Only these
# leave a post for a human; any other code is an infrastructure or
# configuration fault and fails the pass. NOT_FOUND is excluded: the admin
# router also answers an unknown route with it.
_DISCUSSION_POST_REFUSALS = frozenset({
    "BODY_DIGEST_MISMATCH", "CITATION_INVALID", "CREDIT_INVALID", "CREDIT_NOT_PARTICIPANT",
    "DISCUSSION_CAMPAIGN_MISMATCH", "DISCUSSION_CHAIN_TOO_DEEP", "DISCUSSION_EXISTS",
    "DISCUSSION_KIND_MISMATCH", "DISCUSSION_NOT_CITING", "DISCUSSION_NOT_VISIBLE",
    "DISCUSSION_RECORD_MISMATCH", "DISCUSSION_THREAD_REQUIRED", "DISCUSSION_TOPIC_UNSUPPORTED",
})
# The graph moved or the preview aged out: nothing was written, so the pass
# stops and the remaining posts retry next cycle.
_DISCUSSION_RETRY = frozenset({"SNAPSHOT_STALE", "DISCUSSION_PREVIEW_STALE"})


def export_discussion_candidates(
    origin: str, token: str
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Threads, then citing replies, then outcomes waiting to become nodes,
    and the posts the Worker could not read (reported, never fatal)."""
    candidates: list[dict[str, Any]] = []
    corrupt: list[dict[str, Any]] = []
    for kind in _DISCUSSION_EXPORTS:
        cursor = 0
        while True:
            page = _request(origin, "GET",
                            f"/api/participation/admin/export?kind={kind}&cursor={cursor}",
                            token=token)
            rows = page.get("rows")
            if page.get("kind") != kind or not isinstance(rows, list) or not all(
                isinstance(row, dict) and set(row) == {"sequence", "kind", "id"}
                and row["kind"] in _DISCUSSION_ORDER and type(row["sequence"]) is int
                and isinstance(row["id"], str) and _SAFE_ID.fullmatch(row["id"]) is not None
                for row in rows
            ):
                raise MaintainError("INTAKE_INVALID", "unexpected discussion export shape")
            broken = page.get("corrupt", [])
            if not isinstance(broken, list) or not all(
                isinstance(row, dict) and set(row) == {"sequence", "id", "reason"}
                and type(row["sequence"]) is int and row["reason"] == "STORED_DATA_INVALID"
                and isinstance(row["id"], str) and _SAFE_ID.fullmatch(row["id"]) is not None
                for row in broken
            ):
                raise MaintainError("INTAKE_INVALID", "unexpected discussion export shape")
            candidates.extend(rows)
            corrupt.extend(broken)
            next_cursor = page.get("next_cursor")
            if next_cursor is None:
                break
            if type(next_cursor) is not int or next_cursor <= cursor:
                raise MaintainError("INTAKE_INVALID", "invalid export cursor")
            cursor = next_cursor
    # A reply or outcome needs its thread's node, so every thread goes first.
    return sorted(candidates, key=lambda row: (_DISCUSSION_ORDER[row["kind"]], row["sequence"])), corrupt


def _discussion_request(origin: str, token: str, *, campaign_digest_hex: str,
                        snapshot_id: str | None, candidate: dict[str, Any],
                        records: list[dict[str, Any]] | None) -> dict[str, Any]:
    return _request(origin, "POST", "/api/participation/admin/discussion", token=token, body={
        "campaign_digest": campaign_digest_hex, "expected_snapshot_id": snapshot_id,
        "kind": candidate["kind"], "id": candidate["id"], "records": records,
    })


def admit_pending_discussions(origin: str, token: str, *, campaign: dict[str, Any],
                              results: list[dict[str, Any]]) -> dict[str, Any]:
    """Publish the discussion nodes the Worker builds, after validating each."""
    from .hosted_projection import HostedProjectionError, fetch_hosted_graph
    from .research_graph import ResearchGraphError, campaign_digest, validate_research_graph

    digest = campaign_digest(campaign)

    def hosted_graph() -> tuple[list[dict[str, Any]], str | None]:
        try:
            hosted = fetch_hosted_graph(origin, campaign_digest=campaign_digest(campaign))
        except HostedProjectionError as exc:
            raise MaintainError(exc.reason_code, str(exc).split(": ", 1)[-1]) from exc
        if hosted["records"] and hosted["campaign_digest"] != digest:
            raise MaintainError("CAMPAIGN_MISMATCH", "the hosted graph belongs to another campaign")
        records = _hosted_bodies(hosted)
        try:
            validate_research_graph(records, campaign, results)
        except ResearchGraphError as exc:
            raise MaintainError("HOSTED_RECORD_INVALID", str(exc)) from exc
        return records, hosted["snapshot_id"]

    existing, snapshot_id = hosted_graph()
    report: dict[str, Any] = {"admitted": [], "left_for_human": [], "snapshot_id": snapshot_id}
    if not existing:
        # A node joins an existing campaign graph; the Worker refuses otherwise.
        return report
    candidates, corrupt = export_discussion_candidates(origin, token)
    # An unreadable post is left for a human; every other candidate proceeds.
    report["left_for_human"].extend({"id": row["id"], "kind": "DISCUSSION_REPLY", "reason": row["reason"]}
                                    for row in corrupt)
    for candidate in candidates:
        try:
            preview = _discussion_request(
                origin, token, campaign_digest_hex=digest, snapshot_id=snapshot_id,
                candidate=candidate, records=None)
            records = preview.get("records")
            if (preview.get("preview") is not True or not isinstance(records, list) or not records
                    or not all(isinstance(record, dict) for record in records)
                    or records[-1].get("record_type") != candidate["kind"]):
                raise MaintainError("PUBLISH_INVALID", "discussion preview is malformed")
            try:
                validate_research_graph([*existing, *records], campaign, results)
            except ResearchGraphError as exc:
                report["left_for_human"].append({"id": candidate["id"], "kind": candidate["kind"],
                                                 "reason": _reason(exc)})
                continue
            published = _discussion_request(
                origin, token, campaign_digest_hex=digest, snapshot_id=snapshot_id,
                candidate=candidate, records=records)
        except MaintainError as exc:
            if exc.reason_code in _DISCUSSION_RETRY:
                report["stopped"] = exc.reason_code
                break
            if exc.reason_code not in _DISCUSSION_POST_REFUSALS:
                raise
            report["left_for_human"].append({"id": candidate["id"], "kind": candidate["kind"],
                                             "reason": exc.reason_code})
            continue
        if published.get("record_ids") != [record["record_id"] for record in records]:
            raise MaintainError("PUBLISH_INVALID", "discussion records were not published as previewed")
        existing, snapshot_id = hosted_graph()
        if snapshot_id != published.get("snapshot_id") or not {
            record["record_id"] for record in records
        } <= {record["record_id"] for record in existing}:
            raise MaintainError("PUBLISH_INVALID", "discussion records were not observable")
        report["admitted"].append({"id": candidate["id"], "kind": candidate["kind"],
                                   "record_ids": published["record_ids"]})
    report["snapshot_id"] = snapshot_id
    return report


def load_map_biomes(map_path: Path, graph_path: Path, campaign: dict[str, Any],
                    results: list[dict[str, Any]]) -> tuple[frozenset[str], list[dict[str, Any]], str]:
    """The admitter's map ledger (internal #350): the ACTIVE biome set, the ACTIVE
    biomes for the Worker registry, and the ledger digest. Only ACTIVE biomes
    are mirrored: at intake a RETIRED biome and an absent one are refused
    alike, and the ledger caps ACTIVE at 64, inside the Worker's bound. A
    missing ledger holds no biome, so every tag is refused; an invalid one
    fails closed."""
    from .research_graph import ResearchGraphError, load_research_graph
    from .research_map import (
        ResearchMapError, _read_map_rows, effective_biomes, load_map_ledger, map_ledger_digest,
    )

    try:
        if map_path.exists():
            # The admitter holds no bulletin registry, and a campfire pin never
            # changes a biome's status, so the threads the ledger pins are
            # taken as given; every other rule replays in full.
            with map_path.open("rb") as handle:
                raw = _read_map_rows(handle, map_path, require_canonical_eof=True)
            threads = sorted({
                row["subject"]["id"] for row in raw
                if isinstance(row, dict) and row.get("row_type") == "PLACEMENT"
                and isinstance(row.get("subject"), dict) and row["subject"].get("kind") == "THREAD"
                and isinstance(row["subject"].get("id"), str)})
            rows = load_map_ledger(map_path, campaign,
                                   load_research_graph(graph_path, campaign, results),
                                   thread_ids=threads)
        else:
            rows = []
    except (OSError, ResearchGraphError, ResearchMapError) as exc:
        raise MaintainError("MAP_LEDGER_INVALID", str(exc)) from exc
    biomes = [biome for biome in effective_biomes(rows).values() if biome["status"] == "ACTIVE"]
    return frozenset(biome["biome_id"] for biome in biomes), biomes, map_ledger_digest(rows)


def sync_biome_registry(origin: str, token: str, *, campaign_digest_hex: str,
                        map_digest: str, biomes: list[dict[str, Any]]) -> dict[str, Any]:
    """Mirror the map ledger's biomes to the Worker (internal #350), so intake can
    refuse a tag naming a biome that is not ACTIVE. The ledger stays the
    authority; the admitter checks against it again."""
    return _request(origin, "POST", "/api/participation/admin/map/biomes", token=token, body={
        "campaign_digest": campaign_digest_hex, "map_digest": map_digest,
        "biomes": [{"biome_id": biome["biome_id"], "name": biome["name"],
                    "status": biome["status"]} for biome in biomes],
    })


def _now() -> str:
    import datetime
    return datetime.datetime.now(datetime.timezone.utc).isoformat(
    ).replace("+00:00", "Z")


def bulletin_moderate(origin: str, token: str, *, kind: str, entry_id: str,
                      hidden: bool) -> dict:
    return _request(origin, "POST", "/api/participation/admin/bulletin/moderate",
                    token=token, body={"kind": kind, "id": entry_id, "hidden": hidden})


def bulletin_suspend(origin: str, token: str, *, subject: str, suspended: bool,
                     reason: str | None = None) -> dict:
    return _request(origin, "POST", "/api/participation/admin/bulletin/suspend",
                    token=token, body={"subject": subject, "suspended": suspended,
                                       **({"reason": reason} if reason else {})})


def bulletin_outcome(origin: str, token: str, *, thread_id: str, work_state: str,
                     summary: str, credit: list | None = None,
                     evidence: list | None = None,
                     release_id: str | None = None) -> dict:
    """Publish the maintainer-reported public outcome for a thread. This is a
    maintainer report, never an independently verified deployment claim."""
    return _request(origin, "POST", "/api/participation/admin/bulletin/outcome",
                    token=token, body={"thread_id": thread_id,
                                       "work_state": work_state,
                                       "summary": summary,
                                       "credit": credit or [],
                                       "evidence": evidence or [],
                                       **({"release_id": release_id}
                                          if release_id else {})})


# --- Automatic LEAD admission (internal #230) -------------------------------------
#
# A LEAD is bounded, non-executable text with no evidence claim. The Python
# validator is still the only authority: each pending LEAD or SOURCE is
# validated against the CURRENT hosted graph and either admitted+published or
# rejected with the validator's own message as the recorded reason. A proposal
# of any other kind is rejected with NOT_PROPOSABLE: the graph never admits one
# from a proposal, and intake has refused them since 2026-10-11. Other
# campaigns are left to their own instance. Admission is storage of a
# well-formed hypothesis, never review or endorsement.

_SAFE_ID = re.compile(r"[A-Za-z0-9_-]{1,128}")
PROPOSABLE_KINDS = frozenset({"LEAD", "SOURCE"})
# The Worker's KIND_NOT_PROPOSABLE, said where the participant reads it: the decision reason.
NOT_PROPOSABLE = ("KIND_NOT_PROPOSABLE: only LEAD and SOURCE records can be proposed. EXPERIMENT and "
                  "REPRODUCTION records come from evaluator jobs, and the graph refuses other kinds "
                  "from a proposal. File the write-up as a LEAD with the same parents and put the "
                  "findings in its hypothesis, mechanism, expected_effect and test_plan.")
_LEDGER_NAME = re.compile(r"[A-Za-z0-9_-]{1,128}\.json")


def _write_ledger(path: Path, entry: dict[str, Any]) -> None:
    """Durable before the irreversible remote decision."""
    _write_atomic(path, json.dumps(entry, sort_keys=True).encode())


def _write_atomic(path: Path, payload: bytes) -> None:
    """Same-directory temp file, fsync, atomic rename, directory fsync."""
    import os
    temp = path.with_name(path.name + ".tmp")
    descriptor = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_CLOEXEC, 0o600)
    try:
        os.write(descriptor, payload)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    os.replace(temp, path)
    directory = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def _load_ledger_entry(path: Path) -> dict[str, Any] | None:
    """Exact-shape read of one retained decision; None means malformed."""
    try:
        entry = json.loads(path.read_text())
    except (OSError, ValueError):
        return None
    if (not isinstance(entry, dict) or set(entry) != {"source_id", "record"}
            or entry["source_id"] != path.stem
            or not isinstance(entry["record"], dict)):
        return None
    return entry


def _hosted_bodies(hosted: dict[str, Any]) -> list[dict[str, Any]]:
    bodies = []
    for item in hosted["records"]:
        body = item.get("record", item)
        if not isinstance(body, dict) or body.get("record_id") != item.get("record_id"):
            raise MaintainError("HOSTED_RECORD_INVALID",
                                "hosted wrapper and canonical record identities differ")
        bodies.append(body)
    return bodies


def _reason(exc: BaseException) -> str:
    text = str(exc)
    if isinstance(exc, MaintainError):
        text = text.split(": ", 1)[-1]
    return text[:500] or "lead refused by the research core"


def _commit_lead(origin: str, token: str, *, campaign_digest_hex: str,
                 entry: dict[str, Any], hosted_ids: set[str],
                 snapshot_id: str | None) -> str | None:
    """Atomically admit and publish one ledgered lead.

    Returns the new snapshot id, or None when nothing was published because
    the record was already hosted. A stale snapshot leaves the proposal
    PROPOSED, so the next cycle can rebuild it against the new graph head.
    """
    record = entry["record"]
    if record["record_id"] in hosted_ids:
        return None
    published = _request(
        origin, "POST", "/api/participation/admin/admit-lead", token=token,
        body={"campaign_digest": campaign_digest_hex,
              "expected_snapshot_id": snapshot_id,
              "proposal_id": entry["source_id"],
              "record_id": record["record_id"], "record": record})
    new_snapshot = published.get("snapshot_id")
    if not isinstance(new_snapshot, str):
        raise MaintainError("PUBLISH_INVALID", "publish response lacks a snapshot id")
    return new_snapshot


def admit_pending_leads(origin: str, token: str, *, campaign: dict[str, Any],
                        results: list[dict[str, Any]], ledger_dir: Path,
                        source_fetcher: Any = None,
                        active_biomes: frozenset[str] | set[str] = frozenset(),
                        private_origin: bool = False) -> dict[str, Any]:
    """One admission cycle over this campaign's proposals: LEAD and SOURCE are
    validated, any other kind is rejected (NOT_PROPOSABLE). Returns a report
    of what was admitted, rejected, deferred and skipped as another campaign's
    or already decided (``left_for_human``, a count). Raises
    MaintainError when the hosted graph itself cannot be trusted; nothing is
    admitted in that case. ``active_biomes`` is the map ledger's ACTIVE set
    (internal #350); with none, any tagged proposal is refused. ``private_origin`` reads
    a private research instance's graph with the maintainer token."""
    from .hosted_projection import HostedProjectionError, fetch_hosted_graph
    from .research_graph import (
        RECORD_SCHEMA_VERSION_V2, ResearchGraphError, campaign_digest,
        validate_research_graph,
    )

    digest = campaign_digest(campaign)
    try:
        hosted = fetch_hosted_graph(origin, campaign_digest=campaign_digest(campaign),
                                    maintainer_token=token if private_origin else None)
    except HostedProjectionError as exc:
        raise MaintainError(exc.reason_code, str(exc).split(": ", 1)[-1]) from exc
    if hosted["records"] and hosted["campaign_digest"] != digest:
        raise MaintainError("CAMPAIGN_MISMATCH",
                            "the hosted graph belongs to another campaign")
    existing = _hosted_bodies(hosted)
    try:
        validate_research_graph(existing, campaign, results)
    except ResearchGraphError as exc:
        raise MaintainError("HOSTED_RECORD_INVALID", str(exc)) from exc
    hosted_ids = {body["record_id"] for body in existing}
    snapshot_id = hosted["snapshot_id"]
    report: dict[str, Any] = {"admitted": [], "rejected": [], "deferred": [], "replayed": [],
                              "stale_ledger": [], "left_for_human": 0}
    snapshot_dir = ledger_dir / _SNAPSHOT_DIR

    # 1. Replay decisions retained before a crash. Persisted content never
    #    substitutes for current validation: the record is re-run through the
    #    canonical validator against the live graph, so a stale sequence,
    #    a tampered payload or an illegal edge stays on disk for a human
    #    instead of reaching the publication authority.
    ledger_dir.mkdir(parents=True, exist_ok=True)
    report["malformed_ledger"] = []
    for path in sorted(ledger_dir.iterdir()):
        if not _LEDGER_NAME.fullmatch(path.name):
            continue
        entry = _load_ledger_entry(path)
        if entry is None:
            report["malformed_ledger"].append(path.name)
            continue
        record = entry["record"]
        if record.get("record_id") not in hosted_ids:
            # A v1 decision retained from before the internal #345 cutover is refused by
            # the Worker, so it is never sent, even while the hosted graph is
            # still all v1. A still-pending proposal is rebuilt as v2 below;
            # otherwise the file stays on disk for a human.
            if record.get("schema_version") != RECORD_SCHEMA_VERSION_V2:
                report["stale_ledger"].append(
                    {"id": entry["source_id"], "reason": "RECORD_SCHEMA_RETIRED"})
                continue
            try:
                validate_research_graph([*existing, record], campaign, results)
            except ResearchGraphError as exc:
                report["stale_ledger"].append({"id": entry["source_id"], "reason": str(exc)})
                continue
            if any(biome not in active_biomes for biome in record.get("biomes", [])):
                # A tag retired since the decision is not published (internal #350).
                report["stale_ledger"].append({"id": entry["source_id"], "reason": "BIOME_NOT_ACTIVE"})
                continue
            problem = _snapshot_problem(record, snapshot_dir)
            if problem is not None:
                # A digest whose bytes are gone cannot be published as evidence.
                report["stale_ledger"].append({"id": entry["source_id"], "reason": problem})
                continue
        new_snapshot = _commit_lead(origin, token, campaign_digest_hex=digest,
                                    entry=entry, hosted_ids=hosted_ids,
                                    snapshot_id=snapshot_id)
        if new_snapshot is not None:
            snapshot_id = new_snapshot
            existing.append(record)
            hosted_ids.add(record["record_id"])
            report["replayed"].append(entry["source_id"])
        path.unlink()

    # 2. Pending leads, in intake order so a child can follow its parent.
    rows = export_intake(origin, token, kind="proposal")
    report["invalid_intake_id"] = []
    for row in sorted(rows, key=lambda item: item["sequence"]):
        body = row["proposal_body"]
        if row.get("state") != "PROPOSED" or row.get("campaign_digest") != digest:
            report["left_for_human"] += 1
            continue
        # The intake id names the ledger file: refuse anything outside the
        # basename allow-list before any record is built or decided.
        if not isinstance(row.get("id"), str) or _SAFE_ID.fullmatch(row["id"]) is None:
            report["invalid_intake_id"].append(repr(row.get("id"))[:160])
            continue
        if row.get("suspended"):
            decide(origin, token, kind="proposal", intake_id=row["id"], admit=False,
                   reason="author is suspended from public writes")
            report["rejected"].append({"id": row["id"], "reason": "suspended"})
            continue
        if body.get("kind") not in PROPOSABLE_KINDS:
            decide(origin, token, kind="proposal", intake_id=row["id"], admit=False,
                   reason=NOT_PROPOSABLE)
            report["rejected"].append({"id": row["id"], "reason": "KIND_NOT_PROPOSABLE"})
            continue
        try:
            if body["kind"] == "SOURCE":
                record = build_source_record(
                    row, campaign=campaign, existing_records=existing, results=results,
                    snapshot_dir=snapshot_dir, fetcher=source_fetcher,
                    active_biomes=active_biomes)
            else:
                record = build_admitted_record(row, campaign=campaign,
                                               existing_records=existing, results=results,
                                               active_biomes=active_biomes)
        except SourceDeferred as exc:
            report["deferred"].append({"id": row["id"], "reason": _reason(exc)})
            continue
        except (ResearchGraphError, MaintainError) as exc:
            reason = _reason(exc)
            decide(origin, token, kind="proposal", intake_id=row["id"], admit=False,
                   reason=reason)
            report["rejected"].append({"id": row["id"], "reason": reason})
            continue
        entry = {"source_id": row["id"], "record": record}
        ledger_path = ledger_dir / f"{row['id']}.json"
        if ledger_path.resolve().parent != ledger_dir.resolve():
            raise MaintainError("LEDGER_PATH_INVALID", "ledger path escaped its directory")
        _write_ledger(ledger_path, entry)
        new_snapshot = _commit_lead(origin, token, campaign_digest_hex=digest,
                                    entry=entry, hosted_ids=hosted_ids,
                                    snapshot_id=snapshot_id)
        if new_snapshot is not None:
            snapshot_id = new_snapshot
        existing.append(record)
        hosted_ids.add(record["record_id"])
        ledger_path.unlink()
        report["admitted"].append({"id": row["id"], "record_id": record["record_id"]})
    report["snapshot_id"] = snapshot_id
    return report

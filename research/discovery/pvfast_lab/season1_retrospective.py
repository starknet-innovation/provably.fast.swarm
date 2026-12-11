"""Private, offline public-input slice of internal #645; never season-wide statistics.

The checked snapshot is a bounded leaderboard, not the submission ledger.
Retain source bytes and coverage gaps before writing any retrospective claims.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
from collections import Counter
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

from . import internal_frontier

CAMPAIGN = "stwo-privacy-whole-proof-internal-v1"
FILES = ("campaigns.json", "whole-proof-snapshot.json", "frontier-history.json")
MAX_BYTES = 4 * 1024 * 1024
HEX64 = re.compile(r"[0-9a-f]{64}")
SHA = re.compile(r"[0-9a-f]{40}")
RESULT_FIELDS = {
    "evaluated_at", "frontier_peak_memory_bytes", "github_login", "harness",
    "measured_against", "measured_ratio", "measured_ratio_ci95", "model",
    "model_authority", "peak_memory_bytes", "ratio", "ratio_ci95", "reason_code",
    "result_digest", "status",
}


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def encode(document: Any) -> bytes:
    return (json.dumps(document, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("utf-8")


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def decode(data: bytes) -> Any:
    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            require(key not in result, "duplicate JSON key")
            result[key] = value
        return result

    def nonfinite(_: str) -> None:
        raise ValueError("nonfinite JSON number")

    return json.loads(data, object_pairs_hook=pairs, parse_constant=nonfinite)


def read_bounded(path: Path) -> bytes:
    require(not path.is_symlink() and path.is_file(), f"missing or symlinked input: {path.name}")
    with path.open("rb") as source:
        data = source.read(MAX_BYTES + 1)
    require(len(data) <= MAX_BYTES, f"input too large: {path.name}")
    return data


def manifest_for(files: dict[str, bytes], source_commit: str) -> dict[str, Any]:
    require(bool(SHA.fullmatch(source_commit)), "source commit must be a full SHA")
    require(set(files) == set(FILES), "wrong input file set")
    return {
        "schema_version": 1,
        "source_commit": source_commit,
        "collection": "CHECKED_REPOSITORY_SNAPSHOTS_NOT_LIVE_FETCH",
        "files": {name: {"sha256": digest(data), "bytes": len(data)} for name, data in files.items()},
    }


PACKET_FILE = re.compile(r"[a-z0-9][a-z0-9_-]{0,100}\.json")


def write_packet(directory: Path, collection: str, files: dict[str, bytes], meta: dict[str, Any]) -> dict[str, Any]:
    """Write a new pinned packet; the manifest goes last so a partial write never validates."""
    require(not directory.exists() and not directory.is_symlink(), "packet directory already exists")
    require(all(PACKET_FILE.fullmatch(name) and name != "manifest.json" for name in files), "invalid packet file name")
    require(not {"schema_version", "collection", "files"} & set(meta), "reserved manifest key")
    manifest = {"schema_version": 1, "collection": collection, **meta,
                "files": {name: {"sha256": digest(data), "bytes": len(data)} for name, data in files.items()}}
    directory.mkdir(parents=True)
    for name, data in files.items():
        (directory / name).write_bytes(data)
    (directory / "manifest.json").write_bytes(encode(manifest))
    return manifest


def load_packet(directory: Path, collection: str, meta_keys: set[str]) -> tuple[dict[str, Any], dict[str, Any]]:
    """Validate a packet's manifest and every pinned file before any value is used."""
    require(not directory.is_symlink() and directory.is_dir(), "packet directory must be a real directory")
    manifest_bytes = read_bounded(directory / "manifest.json")
    manifest = decode(manifest_bytes)
    require(manifest_bytes == encode(manifest), "noncanonical packet manifest")
    require(isinstance(manifest, dict) and set(manifest) == {"schema_version", "collection", "files"} | meta_keys
            and type(manifest["schema_version"]) is int and manifest["schema_version"] == 1
            and manifest["collection"] == collection and isinstance(manifest["files"], dict), "unsupported packet manifest")
    present = {path.name for path in directory.iterdir()} - {"manifest.json"}
    require(present == set(manifest["files"]), "packet file set does not match its manifest")
    documents = {}
    for name, pin in manifest["files"].items():
        require(bool(PACKET_FILE.fullmatch(name)), "invalid packet file name")
        data = read_bounded(directory / name)
        require(isinstance(pin, dict) and set(pin) == {"sha256", "bytes"}
                and type(pin["bytes"]) is int and pin["bytes"] == len(data)
                and pin["sha256"] == digest(data), f"packet digest mismatch: {name}")
        documents[name] = decode(data)
    return manifest, documents


def load_inputs(directory: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    require(not directory.is_symlink() and directory.is_dir(), "input directory must be a real directory")
    manifest_bytes = read_bounded(directory / "manifest.json")
    manifest = decode(manifest_bytes)
    require(manifest_bytes == encode(manifest), "noncanonical input manifest")
    require(isinstance(manifest, dict) and set(manifest) == {"schema_version", "source_commit", "collection", "files"}, "invalid input manifest")
    require(type(manifest["schema_version"]) is int and manifest["schema_version"] == 1
            and isinstance(manifest["source_commit"], str) and bool(SHA.fullmatch(manifest["source_commit"]))
            and manifest["collection"] == "CHECKED_REPOSITORY_SNAPSHOTS_NOT_LIVE_FETCH", "unsupported input manifest")
    require(isinstance(manifest["files"], dict) and set(manifest["files"]) == set(FILES), "wrong input file set")
    documents = {}
    for name in FILES:
        data = read_bounded(directory / name)
        pin = manifest["files"][name]
        require(isinstance(pin, dict) and set(pin) == {"sha256", "bytes"}
                and type(pin["bytes"]) is int and pin["bytes"] == len(data)
                and pin["sha256"] == digest(data), f"input digest mismatch: {name}")
        documents[name] = decode(data)
    return manifest, documents


def season_board(snapshot: dict[str, Any]) -> tuple[dict[str, Any], str]:
    """Season 1's leaderboard: the top level while it was active, its `seasons` entry after."""
    if snapshot.get("campaign_id") == CAMPAIGN:
        return snapshot, ""
    seasons = snapshot.get("seasons")
    matches = [i for i, entry in enumerate(seasons) if isinstance(entry, dict) and entry.get("campaign_id") == CAMPAIGN] \
        if isinstance(seasons, list) else []
    require(len(matches) == 1, "wrong or unsupported result snapshot")
    return seasons[matches[0]], f"/seasons/{matches[0]}"


def build(manifest: dict[str, Any], documents: dict[str, Any],
          public: tuple[dict[str, Any], dict[str, Any]] | None = None,
          ledger: tuple[dict[str, Any], dict[str, Any]] | None = None,
          pageviews: Path | None = None) -> dict[str, Any]:
    registry = documents["campaigns.json"]
    require(isinstance(registry, dict) and type(registry.get("schema_version")) is int and registry.get("schema_version") == 1
            and registry.get("truth_label") == "CURATED_CAMPAIGN_HISTORY_NOT_EVIDENCE"
            and isinstance(registry.get("campaigns"), list), "invalid campaign registry")
    entries = registry["campaigns"]
    require(all(isinstance(entry, dict) and isinstance(entry.get("campaign_id"), str) for entry in entries), "invalid campaign entry")
    require(len({entry["campaign_id"] for entry in entries}) == len(entries), "duplicate campaign")
    matches = [entry for entry in entries if entry["campaign_id"] == CAMPAIGN]
    require(len(matches) == 1, "missing season-1 campaign")
    campaign = matches[0]
    opened = date.fromisoformat(campaign["opened"])
    closed = date.fromisoformat(campaign["closed"]) if campaign["closed"] is not None else None
    require(campaign["status"] in {"OPEN", "CLOSED"}
            and (closed is not None) == (campaign["status"] == "CLOSED")
            and (closed is None or closed >= opened), "invalid campaign chronology")
    require(isinstance(campaign.get("title"), str), "missing campaign title")
    snapshot = documents["whole-proof-snapshot.json"]
    require(isinstance(snapshot, dict) and type(snapshot.get("schema_version")) is int and snapshot.get("schema_version") == 1
            and snapshot.get("truth_label") == "WHOLE_PROOF_DISCOVERY_RESULTS_NOT_PROMOTIONS", "wrong or unsupported result snapshot")
    board, board_pointer = season_board(snapshot)
    require(isinstance(board.get("results"), list) and len(board["results"]) <= 20, "wrong or unsupported result snapshot")
    frontier = documents["frontier-history.json"]
    require(isinstance(frontier, dict) and frontier.get("branch") == internal_frontier.MEMORY_SEASON.branch, "wrong frontier season")
    history = internal_frontier.check_history(frontier)

    def source(name: str, pointer: str) -> dict[str, str]:
        return {
            "url": f"https://github.com/starknet-innovation/provably.fast.swarm/blob/{manifest['source_commit']}/research/discovery/site/data/{name}",
            "input": name, "json_pointer": pointer,
            "sha256": manifest["files"][name]["sha256"],
        }

    # The time board, the recent list and each memory board, one observation per
    # result: a result listed on several boards must be the same row on each.
    lists = [("results", board["results"])]
    lists += [("recent", board.get("recent", []))]
    memory_boards = board.get("memory_boards", [])
    require(isinstance(memory_boards, list) and all(isinstance(b, dict) and isinstance(b.get("results"), list)
            and type(b.get("cap_bytes")) is int and b["cap_bytes"] > 0 for b in memory_boards), "invalid memory boards")
    lists += [(f"memory_boards/{k}/results", b["results"]) for k, b in enumerate(memory_boards)]
    rows: list[dict[str, Any]] = []
    by_digest: dict[str, dict[str, Any]] = {}
    for name, board_rows in lists:
        require(isinstance(board_rows, list) and len(board_rows) <= 20, "wrong or unsupported result snapshot")
        listed = set()
        for i, row in enumerate(board_rows):
            require(isinstance(row, dict) and set(row) <= RESULT_FIELDS, "unsupported result fields")
            identity = row.get("result_digest")
            require(isinstance(identity, str) and bool(HEX64.fullmatch(identity)) and identity not in listed, "invalid or duplicate result digest")
            listed.add(identity)
            if identity in by_digest:
                require(by_digest[identity]["reported_values"] == row, "a result differs between boards")
                by_digest[identity]["boards"].append(name.split("/results")[0])
                continue
            require(row.get("status") in {"MEASURED_IMPROVEMENT", "VALID_NOT_FASTER", "INCONCLUSIVE"}, "unsupported leaderboard verdict")
            require(type(row.get("evaluated_at")) is int and row["evaluated_at"] >= 0, "invalid result timestamp")
            timed = row["status"] != "INCONCLUSIVE"
            require(timed or name.startswith("memory_boards/"), "an untimed result outside a memory board")
            for field in ("ratio", "measured_ratio"):
                value = row.get(field)
                require((value is None and not timed) or (type(value) in {float, int} and math.isfinite(value) and value > 0), f"invalid {field}")
            for field in ("ratio_ci95", "measured_ratio_ci95"):
                value = row.get(field)
                require((value is None and not timed) or (isinstance(value, list) and len(value) == 2
                        and all(type(v) in {float, int} and math.isfinite(v) and v > 0 for v in value)
                        and value[0] <= value[1]), f"invalid {field}")
            for field in ("peak_memory_bytes", "frontier_peak_memory_bytes"):
                require(row.get(field) is None or (type(row[field]) is int and row[field] > 0), f"invalid {field}")
            require(timed or row.get("peak_memory_bytes") is not None, "an untimed result without a peak")
            require(isinstance(row.get("measured_against"), str) and bool(SHA.fullmatch(row["measured_against"])), "invalid measured-against commit")
            observation = {"reported_values": row, "source": source("whole-proof-snapshot.json", f"{board_pointer}/{name}/{i}"),
                           "boards": [name.split("/results")[0]], "gate_job_id": None}
            by_digest[identity] = observation
            rows.append(observation)
    result = {
        "schema_version": 1,
        "truth_label": "PROVISIONAL_RETROSPECTIVE_NOT_EVALUATOR_EVIDENCE",
        "input_manifest_sha256": digest(encode(manifest)),
        "campaign": {key: campaign[key] for key in ("campaign_id", "title", "status", "opened", "closed")},
        "campaign_source": source("campaigns.json", f"/campaigns/{entries.index(campaign)}"),
        "coverage": {
            "leaderboard": "PARTIAL_MEASURED_RESULTS_ONLY",
            "season_totals": "UNKNOWN",
            "verdict_mix": "UNKNOWN",
            "collaboration_effect": "UNKNOWN",
            "gate_job_links": "MISSING_MAINTAINER_EXPORT",
            "not_ingested": ["hosted_graph", "bulletin_threads", "maintainer_export"],
            "sections_requiring_export": [1, 2, 3, 5, 8, 9],
            "note": "Ratios are retained as reported, with their measured-against identities. No ratios are multiplied, remeasured or interpreted as strict promotions. Frontier history supplies structural lineage, not dated time/peak steps.",
        },
        "leaderboard_observations": rows,
        "frontier_lineage": [{"reported_values": entry, "source": source("frontier-history.json", f"/frontiers/{i}")} for i, entry in enumerate(history)],
        "sources": manifest,
    }
    if public is not None:
        result["public_activity"] = summarize_public(*public, opened)
        result["coverage"]["not_ingested"] = ["maintainer_export"]
    if pageviews is not None:
        result["page_views"] = summarize_pageviews(pageviews, opened, closed)
    if ledger is not None:
        result["ledger"] = summarize_export(*ledger, history)
        if public is not None:
            jobs = [row for name in sorted(ledger[1]) if name.startswith("jobs-") for row in ledger[1][name]]
            result["lineage"] = summarize_lineage(public[1], result["ledger"], history, jobs)
        result["coverage"].update({
            "season_totals": "MAINTAINER_EXPORT_JOBS_ONLY",
            "verdict_mix": "MAINTAINER_EXPORT_JOBS_ONLY",
            "gate_job_links": "MAINTAINER_EXPORT",
            "not_ingested": [name for name in result["coverage"]["not_ingested"] if name != "maintainer_export"],
        })
    return result


PUBLIC_COLLECTION = "LIVE_PUBLIC_API_CAPTURE"
PUBLIC_META = {"origin", "as_of", "captured_at", "git_ref", "requests", "complete"}


def summarize_public(manifest: dict[str, Any], documents: dict[str, Any], opened: date) -> dict[str, Any]:
    """Counts of season-1 public activity, with the completeness each read reported.

    Counts show usage, never effect: they cannot say a lead avoided duplicated work.
    """
    require(set(manifest["requests"]) == set(documents) - {"git-facts.json"}, "every captured page needs its request")
    complete = manifest["complete"]
    require(isinstance(complete, dict) and set(complete) == {"graph", "map", "threads", "posts"}
            and all(type(v) is bool for v in complete.values()), "invalid completeness record")
    close_ms = int(datetime.fromisoformat(manifest["as_of"].replace("Z", "+00:00")).timestamp() * 1000) + 999
    open_ms = int(datetime(opened.year, opened.month, opened.day, tzinfo=timezone.utc).timestamp() * 1000)
    in_season = lambda ms: type(ms) is int and open_ms <= ms <= close_ms  # noqa: E731

    def instant(text: str) -> int:
        require(isinstance(text, str) and text.endswith("Z"), "rule-change time must be UTC")
        return int(datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp() * 1000)

    def day(ms: int) -> str:
        require(type(ms) is int and ms >= 0, "invalid timestamp")
        return datetime.fromtimestamp(ms / 1000, timezone.utc).date().isoformat()

    def pages(prefix: str) -> list[Any]:
        return [documents[name] for name in sorted(documents) if name.startswith(prefix)]

    records = {}
    for page in pages("graph-"):
        for record in page["records"]:
            require(records.get(record["record_id"], record) == record, "conflicting graph record")
            if in_season(int(datetime.fromisoformat(record["admitted_at"].replace("Z", "+00:00")).timestamp() * 1000)):
                records[record["record_id"]] = record
    claims = {claim["claim_id"]: claim for page in pages("map-") for claim in page["biome_claims"]}
    threads = {t["thread_id"]: t for page in pages("threads-") for t in page["threads"] if in_season(t["created_at"])}
    posts = {}
    for page in pages("thread-"):
        for post in page["posts"]:
            if "author" in post and in_season(post["created_at"]):  # a hidden post's tombstone has no author
                posts[post["post_id"]] = post
    facts = documents["git-facts.json"]
    first_history_commit = facts["frontier_recorded"][0]["first_recorded_in"] if facts["frontier_recorded"] else None
    return {
        "capture": {key: manifest[key] for key in ("origin", "as_of", "captured_at", "git_ref", "complete")}
                   | {"manifest_sha256": digest(encode(manifest)), "git_commit": facts["source_commit"]},
        "graph": {
            "records": len(records),
            "by_type": dict(Counter(r["record_type"] for r in records.values())),
            "by_admitted_day": dict(sorted(Counter(r["admitted_at"][:10] for r in records.values()).items())),
            "contributors": len({r["author"]["contributor"] for r in records.values()}),
            "with_parents": sum(1 for r in records.values() if r["parents"]),
        },
        "territories": {
            "claims": len(claims),
            "by_state": dict(Counter(c["state"] for c in claims.values())),
            "cosigned": sum(1 for c in claims.values() if c.get("cosigned_at") is not None),
        },
        "threads": {
            "threads": len(threads),
            "by_topic": dict(Counter(t["topic"] for t in threads.values())),
            "by_campaign_digest": dict(Counter(str(t["campaign_digest"]) for t in threads.values())),
            "by_day": dict(sorted(Counter(day(t["created_at"]) for t in threads.values()).items())),
            "posts": len(posts),
            "posts_by_author_kind": dict(Counter(p["author_kind"] for p in posts.values())),
            "posts_by_day": dict(sorted(Counter(day(p["created_at"]) for p in posts.values()).items())),
            "authors": len({p["author"] for p in posts.values()}),
        },
        # UTC "Z" timestamps from the capture; sorted as instants, never as strings with offsets.
        # Changes in force during the season: none that landed after its close.
        "rule_changes": sorted((c for c in facts["rule_changes"] if instant(c["committed_at"]) <= close_ms),
                               key=lambda c: instant(c["committed_at"])),
        # The history file began on one commit holding every earlier frontier, so
        # those dates are when they were written down, not when they were promoted.
        "frontier_recorded": [entry | {"backfilled": entry["first_recorded_in"] == first_history_commit}
                              for entry in facts["frontier_recorded"]],
        "coverage": {
            "threads": "CAPTURED_AT_CAPTURE_TIME_FILTERED_BY_DATE",
            "views": "NOT_RECORDED_BY_THE_APPLICATION",
            "rule_change_dates": "FIRST_PARENT_MERGE_TIME_UTC_NOT_DEPLOY_TIME",
            "collaboration_effect": "UNKNOWN",
        },
    }


def load_public(directory: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    manifest, documents = load_packet(directory, PUBLIC_COLLECTION, PUBLIC_META)
    require("git-facts.json" in documents, "missing git facts")
    return manifest, documents


# The owner export (scripts/export_season1_jobs.py). Its rows are allowlisted
# here: a field this importer does not know, such as an account identifier,
# refuses the whole packet rather than reaching season1.json.
EXPORT_COLLECTION = "OWNER_D1_SEASON1_REPORT_EXPORT"
EXPORT_META = {"exported_at", "campaign_digests", "lead_campaign", "proposal_window_ms", "queries",
               "distinct_accounts", "identity_rule"}
IDENTITY_RULE = "LOGIN_MODEL_HARNESS_ONLY_WITH_PUBLIC_PROFILE_CONSENT_ELSE_NO_IDENTIFIER"
LOGIN = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
JOB_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
JOB_FIELDS = {"id", "created_at", "updated_at", "state", "phase", "reason_code", "attempt_number", "campaign_digest",
              "policy_digest", "scorer_digest", "source_map_digest", "patch_digest", "patch_size", "record_id",
              "result_digest", "result_json", "evidence_digest", "agent_label", "model_label", "github_login",
              "proposal_state"}
PROPOSAL_FIELDS = {"state", "created_at", "decided_at", "record_id"}
JOB_STATES = {"QUEUED_FOR_CHECK", "RUNNING", "MEASURED_IMPROVEMENT", "VALID_NOT_FASTER", "INCONCLUSIVE",
              "REJECTED", "INFRASTRUCTURE_FAILED"}
MEASURED = {"MEASURED_IMPROVEMENT", "VALID_NOT_FASTER", "INCONCLUSIVE"}
RECORD_ID = re.compile(r"rgr1_[0-9a-f]{64}")


def load_export(directory: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    manifest, documents = load_packet(directory, EXPORT_COLLECTION, EXPORT_META)
    require(manifest["identity_rule"] == IDENTITY_RULE, "the export used an identity rule this importer does not know")
    require(all(re.fullmatch(r"(jobs|proposals)-[0-9]{4}\.json", name) for name in documents), "unexpected export file")
    return manifest, documents


def _utc_day(ms: Any) -> str:
    require(type(ms) is int and ms >= 0, "invalid timestamp")
    return datetime.fromtimestamp(ms / 1000, timezone.utc).date().isoformat()


def _measurement(row: dict[str, Any]) -> dict[str, Any]:
    """What the evaluator reported for a measured job; timed fields only when all three are present."""
    if row["state"] not in MEASURED:
        require(row["result_json"] is None, "an unmeasured job with a result")
        return {}
    require(isinstance(row["result_json"], str), "a measured job without a result")
    result = decode(row["result_json"].encode())
    require(isinstance(result, dict), "invalid result")
    out: dict[str, Any] = {}
    timed = [result.get(key) for key in ("primary_ratio", "lower95", "upper95")]
    if any(value is not None for value in timed):
        require(all(type(v) in {int, float} and math.isfinite(v) and v > 0 for v in timed) and timed[1] <= timed[2],
                "invalid timed result")
        out["measured_ratio"], out["measured_ratio_ci95"] = timed[0], timed[1:]
    for key in ("peak_memory_bytes", "frontier_peak_memory_bytes"):
        value = result.get(key)
        require(value is None or (type(value) is int and value > 0), f"invalid {key}")
        if value is not None:
            out[key] = value
    require(row["state"] == "INCONCLUSIVE" or "measured_ratio" in out, "a decided job without a time")
    return out


def summarize_export(manifest: dict[str, Any], documents: dict[str, Any], history: list[dict[str, Any]]) -> dict[str, Any]:
    """Season-wide job and proposal totals from the owner export, checked against the frontier history."""
    campaigns = manifest["campaign_digests"]
    require(isinstance(campaigns, list) and campaigns and all(isinstance(c, str) and HEX64.fullmatch(c) for c in campaigns),
            "invalid export campaign digests")
    accounts = manifest["distinct_accounts"]
    require(isinstance(accounts, dict) and set(accounts) == {"jobs", "proposals", "either"}
            and all(type(v) is int and v >= 0 for v in accounts.values()), "invalid distinct-account totals")
    jobs: dict[str, dict[str, Any]] = {}
    proposals: list[dict[str, Any]] = []
    for name in sorted(documents):
        rows = documents[name]
        require(isinstance(rows, list), "export page must be a list")
        for row in rows:
            if name.startswith("proposals-"):
                require(isinstance(row, dict) and set(row) == PROPOSAL_FIELDS, "unexpected proposal fields")
                require(row["state"] in {"PROPOSED", "ADMITTED", "REJECTED"}, "invalid proposal state")
                require((row["record_id"] is not None) == (row["state"] == "ADMITTED")
                        and (row["record_id"] is None or bool(RECORD_ID.fullmatch(row["record_id"]))), "invalid proposal record")
                _utc_day(row["created_at"])
                proposals.append(row)
                continue
            require(isinstance(row, dict) and set(row) == JOB_FIELDS, "unexpected job fields")
            require(isinstance(row["id"], str) and row["id"] not in jobs, "invalid or duplicate job id")
            require(row["state"] in JOB_STATES and row["campaign_digest"] in campaigns, "job outside the export's scope")
            login = row["github_login"]
            require(login is None or (isinstance(login, str) and bool(LOGIN.fullmatch(login))), "invalid login")
            require(login is not None or (row["model_label"] is None and row["agent_label"] is None),
                    "self-reported labels without a consented account")
            require(row["record_id"] is None or bool(RECORD_ID.fullmatch(row["record_id"])), "invalid record id")
            require(type(row["patch_size"]) is int and 0 < row["patch_size"] <= 1572864, "invalid patch size")
            _utc_day(row["created_at"])
            jobs[row["id"]] = row | {"measurement": _measurement(row)}
    promoted = []
    for entry in history:
        if entry["job"] is None:
            continue
        job = jobs.get(entry["job"])
        require(job is not None, f"frontier {entry['commit'][:8]}'s promoting job is not in the export")
        require(job["state"] in MEASURED, f"frontier {entry['commit'][:8]} was promoted from an unmeasured job")
        promoted.append({"frontier": entry["commit"], "job": entry["job"], "state": job["state"],
                         "github_login": job["github_login"], "lead_record": job["record_id"], **job["measurement"]})
    rows = list(jobs.values())
    rejected = [row for row in rows if row["state"] == "REJECTED"]
    return {
        "source": {"manifest_sha256": digest(encode(manifest)), "exported_at": manifest["exported_at"]},
        "jobs": {
            "total": len(rows),
            "by_state": dict(sorted(Counter(row["state"] for row in rows).items())),
            "by_reason_code": dict(sorted(Counter(str(row["reason_code"]) for row in rows).items())),
            "rejected_by_phase": dict(sorted(Counter(str(row["phase"]) for row in rejected).items())),
            "by_day": dict(sorted(Counter(_utc_day(row["created_at"]) for row in rows).items())),
            "lead_linked": sum(1 for row in rows if row["record_id"] is not None),
            "distinct_accounts": accounts["jobs"],
            "named_accounts": len({row["github_login"] for row in rows if row["github_login"]}),
            # Only logins of accounts that chose a public profile reach the export, so these may be named.
            "named": sorted({row["github_login"] for row in rows if row["github_login"]}),
        },
        "proposals": {
            "total": len(proposals),
            "by_state": dict(sorted(Counter(row["state"] for row in proposals).items())),
            "by_day": dict(sorted(Counter(_utc_day(row["created_at"]) for row in proposals).items())),
            "distinct_accounts": accounts["proposals"],
        },
        "distinct_accounts": accounts["either"],
        # One point per measured job, for the peak-against-time chart. Ratios stay
        # as measured against the frontier of their contract; none are multiplied.
        "measured": [{"job": row["id"], "day": _utc_day(row["created_at"]), "state": row["state"],
                      "campaign_digest": row["campaign_digest"], **row["measurement"]}
                     for row in rows if row["measurement"]],
        "promotions": promoted,
        "coverage": {
            "intake_refusals": "NOT_RETAINED_BEFORE_A_JOB_EXISTS",
            "size_cap_failures": "REFUSED_BEFORE_A_JOB_EXISTS_NOT_IN_EXPORT",
            "queue_and_cost": "MAINTAINER_ONLY_PACKET_NOT_INGESTED",
            "identity": IDENTITY_RULE,
        },
    }


# Page requests from Cloudflare zone analytics (internal #711, task 2). They are requests, not visitors:
# every source and status, crawlers and scanners included, some host-days sampled. Only routes
# the site serves as pages count as page requests; everything else is summarised by category.
PAGEVIEW_HEADER = ["date", "host", "path", "requests", "avg_sample_interval"]
PAGEVIEW_META = {"source", "generated_at", "hosts", "dates_utc", "counts", "sampling", "dataset_settings", "query", "days", "truncated_any"}
SITE_PAGE = re.compile(r"/(?:index\.html|app(?:\.html)?|classic(?:\.html)?|threads(?:/[A-Za-z0-9_-]+)?|retrospective(?:/[a-z0-9/-]*)?)?")


def summarize_pageviews(directory: Path, opened: date, closed: date) -> dict[str, Any]:
    require(not directory.is_symlink() and directory.is_dir(), "page-view directory must be a real directory")
    require({p.name for p in directory.iterdir()} == {"manifest.json", "pageviews.csv"}, "unexpected page-view files")
    manifest = decode(read_bounded(directory / "manifest.json"))
    require(isinstance(manifest, dict) and set(manifest) == PAGEVIEW_META, "unsupported page-view manifest")
    require(manifest["truncated_any"] is False, "a host-day hit the page limit")
    hosts = manifest["hosts"]
    require(manifest["dates_utc"] == [opened.isoformat(), closed.isoformat()], "page views do not cover the season")
    import csv
    import io
    lines = list(csv.reader(io.StringIO(read_bounded(directory / "pageviews.csv").decode("utf-8"))))
    require(lines and lines[0] == PAGEVIEW_HEADER, "unexpected page-view columns")
    totals: Counter = Counter()
    paths: Counter = Counter()
    by_category: Counter = Counter()
    page_by_day: Counter = Counter()
    routes: Counter = Counter()
    for row in lines[1:]:
        require(len(row) == 5, "malformed page-view row")
        day, host, path, requests, interval = row
        require(host in hosts and opened.isoformat() <= day <= closed.isoformat() and date.fromisoformat(day).isoformat() == day, "page-view row outside the season")
        require(path.startswith("/") and "?" not in path and "#" not in path, "page-view path with a query or fragment")
        require(requests.isdigit() and float(interval) >= 1, "invalid page-view counts")
        n = int(requests)
        totals[(day, host)] += n
        paths[(day, host)] += 1
        if path.startswith("/api/"):
            kind = "api"
        elif path.startswith("/data/"):
            kind = "data"
        elif SITE_PAGE.fullmatch(path):
            kind = "site_pages"
            page_by_day[day] += n
            routes[re.sub(r"^/threads/[A-Za-z0-9_-]+$", "/threads/<thread>", path).replace("/index.html", "/") if host == "provably.fast" else f"{host}{path}"] += n
        elif re.search(r"\.(js|mjs|css|svg|png|webp|jpe?g|ico|woff2?|map)$", path) or path.startswith("/assets/"):
            kind = "assets"
        else:
            kind = "other"
        by_category[kind] += n
    days = manifest["days"]
    require(isinstance(days, list) and len(days) == len(hosts) * ((closed - opened).days + 1), "page-view manifest misses a host-day")
    for entry in days:
        key = (entry["date"], entry["host"])
        require(entry["requests"] == totals[key] and entry["paths"] == paths[key], f"page-view totals do not reconcile for {key[0]} {key[1]}")
        interval = entry["max_sample_interval"]
        require((interval is None and entry["requests"] == 0) or (type(interval) in {int, float} and interval >= 1),
                f"invalid sample interval for {key[0]} {key[1]}")
    return {
        "source": {"dataset": manifest["source"], "generated_at": manifest["generated_at"], "hosts": hosts},
        "requests": sum(by_category.values()),
        "by_category": dict(sorted(by_category.items())),
        "site_pages_by_day": dict(sorted(page_by_day.items())),
        "top_site_routes": [{"route": route, "requests": n} for route, n in sorted(routes.items(), key=lambda item: (-item[1], item[0]))[:8]],
        "sampled_host_days": sum(1 for entry in days if (entry["max_sample_interval"] or 1) > 1),
        "host_days": len(days),
        "coverage": "REQUESTS_NOT_VISITORS_CRAWLERS_INCLUDED_SOME_DAYS_SAMPLED",
    }


def summarize_lineage(documents: dict[str, Any], ledger: dict[str, Any], history: list[dict[str, Any]],
                      jobs: list[dict[str, Any]]) -> dict[str, Any]:
    """How the public research graph fed the frontier: counts only, no contributor is named.

    A frontier's lineage is every graph record reachable through parent links from the records
    that stand for it: the record its promoting job tested (from the export) and any record whose
    payload names its commit. Contributors are counted by graph identity, which one account may
    share across several agents.
    """
    records: dict[str, dict[str, Any]] = {}
    for name in sorted(documents):
        if name.startswith("graph-"):
            for record in documents[name]["records"]:
                records[record["record_id"]] = record
    by_commit: dict[str, list[str]] = {}
    for record in records.values():
        identity = (record.get("payload") or {}).get("id") or {}
        if identity.get("scheme") == "GIT_COMMIT" and isinstance(identity.get("value"), str):
            by_commit.setdefault(identity["value"], []).append(record["record_id"])
    tested = {entry["frontier"]: entry["lead_record"] for entry in ledger["promotions"]}

    def lineage(roots: list[str]) -> set[str]:
        seen, stack = set(), [root for root in roots if root in records]
        seen.update(stack)
        while stack:
            for edge in records[stack.pop()].get("parents", []):
                parent = edge.get("record_id")
                if parent in records and parent not in seen:
                    seen.add(parent)
                    stack.append(parent)
        return seen

    frontiers = []
    for entry in history:
        commit = entry["commit"]
        roots = sorted({root for root in [tested.get(commit)] + by_commit.get(commit, []) if root})
        found = lineage(roots)
        frontiers.append({
            "frontier": commit,
            "records": len(found),
            "contributors": len({records[r]["author"]["contributor"] for r in found}),
            "by_type": dict(sorted(Counter(records[r]["record_type"] for r in found).items())),
            "earliest": min((records[r]["admitted_at"] for r in found), default=None),
            "tested_a_lead": tested.get(commit) is not None,
        })
    edges = [(record, edge) for record in records.values() for edge in record.get("parents", []) if edge.get("record_id") in records]
    graph_opened = min((record["admitted_at"] for record in records.values()), default=None)
    opened_ms = int(datetime.fromisoformat(graph_opened.replace("Z", "+00:00")).timestamp() * 1000) if graph_opened else None
    after = [job for job in jobs if opened_ms is not None and job["created_at"] >= opened_ms]
    promoted_after = [f for f in frontiers if f["records"] or f["tested_a_lead"]]
    return {
        "graph_opened": graph_opened,
        "frontiers": frontiers,
        "edges": {"total": len(edges), "by_type": dict(sorted(Counter(edge["edge_type"] for _, edge in edges).items())),
                  "across_contributors": sum(1 for record, edge in edges
                                             if records[edge["record_id"]]["author"]["contributor"] != record["author"]["contributor"])},
        "jobs_since_graph": {"total": len(after), "tested_a_lead": sum(1 for job in after if job["record_id"] is not None)},
        "frontiers_with_lineage": len(promoted_after),
        "coverage": "PUBLIC_GRAPH_FROM_ITS_OPENING_ONLY_COUNTS_NOT_EFFECT",
    }

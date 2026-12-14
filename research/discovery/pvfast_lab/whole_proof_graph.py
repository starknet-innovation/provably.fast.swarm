"""Whole-proof (Challenge 2) results as research graph attempts (internal #343).

The Worker publishes an EXPERIMENT for a whole-proof job that names an admitted lead,
and serves the job's evaluator result next to it (GET /api/internal-proof/graph-results).
The graph's own campaign stays the research campaign; the result names the whole-proof
contract it was measured under, which must be one the published frontier history
(site/data/frontier-history.json) lists. The site import retains those rows here, beside
the research campaign's results.jsonl, so every later command replays the same bytes.

A result row is the Worker's, digest-checked: the graph never trusts a ratio it cannot
recompute from the retained result_json.
"""
from __future__ import annotations

import datetime as dt
from decimal import ROUND_HALF_UP, Decimal
import functools
import hashlib
import json
import math
import os
import re
from pathlib import Path
from typing import Any, Iterable

from . import internal_frontier

CAMPAIGN_ID = internal_frontier.CAMPAIGN_ID
RESULT_DOMAIN = "provably.fast/internal-result/v1"
RESULTS_NAME = "whole-proof-results.jsonl"
SITE_DATA = Path(__file__).resolve().parents[1] / "site/data"
# The memory season's history; every season's is read through histories().
HISTORY = SITE_DATA / internal_frontier.MEMORY_SEASON.history_name
ROW_KEYS = {"job_id", "campaign_digest", "state", "reason_code", "result_json",
            "result_digest", "created_at", "model_label", "patch_digest"}
RATIO_KEYS = {"primary_ratio", "lower95", "upper95", "evidence_digest"}
MEMORY_KEYS = {"peak_memory_bytes", "frontier_peak_memory_bytes"}
# Measured results the graph records. INCONCLUSIVE, REJECTED and INFRASTRUCTURE_FAILED
# jobs are never published, so they never support or refute a lead. Nor is a job whose patch is
# already in its frontier (patch_in_frontier): the Worker leaves it out of the admitter's export.
STATES = frozenset({"MEASURED_IMPROVEMENT", "VALID_NOT_FASTER"})
# The memory season's promotion rule, smaller first (2026-10-08): a job beats the frontier when
# its peak memory is at most MEMORY_LIMIT of the frontier's, both measured in the same job, and
# it proves no slower than the unmodified prover: the upper bound of its time against the
# frontier, times that frontier's own time against the unmodified prover, is at most
# MAX_PINNED_RATIO. Such a job supports its lead even when it was not measured faster.
MEMORY_LIMIT = 0.99
MAX_PINNED_RATIO = 1.0
# The provable-security season's rule, time first (internal issue #629): a job beats the frontier when
# the slow end of its 95% time interval is at most TIME_LIMIT of the frontier's time in the same
# job and its peak memory is at most MEMORY_CEILING of the frontier's. Less memory alone earns
# nothing there; more memory than the frontier refutes, however fast.
TIME_LIMIT = 0.99
MEMORY_CEILING = 1.01
# An experiment published before smaller first (internal #538, merged 2026-10-08 20:08:59 UTC) carries the
# verdict and text of the rule then in force, the weighted score: (peak / frontier peak) ** 0.75 *
# upper95 ** 0.25 at most 0.97, with upper95 at most 1.10. Published records never change, so each
# is judged by the rule of the day it was published.
SMALLER_FIRST_FROM = dt.datetime(2026, 10, 8, 20, 8, 59, tzinfo=dt.timezone.utc)
GIB = 1 << 30
JOB_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
HEX64 = re.compile(r"[0-9a-f]{64}")
REASON = re.compile(r"[A-Z0-9_]{3,64}")
MAX_ROW_BYTES = 8192


class WholeProofResultError(ValueError):
    pass


@functools.lru_cache(maxsize=1)
def histories(directory: Path = SITE_DATA) -> dict[str, list[dict[str, Any]]]:
    """Each season's checked frontier chain, by campaign id. A season whose history is not
    published yet has none."""
    found = {}
    for season in internal_frontier.SEASONS:
        path = directory / season.history_name
        if path.exists():
            history = json.loads(path.read_text(encoding="ascii"))
            found[season.campaign_id] = internal_frontier.check_history(history)
    return found


def _entries() -> list[tuple[internal_frontier.Season, dict[str, Any]]]:
    return [(internal_frontier.season_by_id(campaign_id), entry)
            for campaign_id, frontiers in histories().items() for entry in frontiers]


def contract_digests() -> frozenset[str]:
    """Campaign digests of every frontier a contract can time against, in every season."""
    return frozenset(entry["campaign_digest"] for _, entry in _entries()
                     if entry["campaign_digest"] is not None)


def season_of(contract_digest: str) -> internal_frontier.Season:
    """The season whose published history holds the frontier a contract times against."""
    for season, entry in _entries():
        if entry["campaign_digest"] == contract_digest:
            return season
    raise KeyError(contract_digest)


def objective(contract_digest: str) -> str:
    """What the season of a contract scores: memory or time."""
    return season_of(contract_digest).objective


def _entry(contract_digest: str) -> dict[str, Any]:
    for _, entry in _entries():
        if entry["campaign_digest"] == contract_digest:
            return entry
    raise KeyError(contract_digest)


def frontier_commit(contract_digest: str) -> str:
    """The frontier commit a contract times patches against."""
    return _entry(contract_digest)["commit"]


def frontier_ratio(contract_digest: str) -> float:
    """That frontier's time as a share of its season's unmodified prover."""
    return _entry(contract_digest)["ratio"]


def _frontier_patches() -> dict[str, frozenset[str]]:
    by_contract = {}
    for frontiers in histories().values():
        patches: set[str] = set()
        for entry in frontiers:
            if entry["patch_sha256"] is not None:
                patches.add(entry["patch_sha256"])
            if entry["campaign_digest"] is not None:
                by_contract[entry["campaign_digest"]] = frozenset(patches)
    return by_contract


def patch_in_frontier(contract_digest: str, patch_digest: str) -> bool:
    """Whether a job's patch is already in the frontier its contract times against: the patch of a
    promotion up to that frontier, which is one first-parent chain from the pinned base. Such a job
    measured the frontier against itself, so the Worker publishes no experiment and its lead gets
    no verdict (whole-proof-graph.ts frontierPatches); job 0a5943be refuted its own lead that way."""
    return patch_digest in _frontier_patches().get(contract_digest, frozenset())


def _fixed(value: float, places: int = 4) -> str:
    """JavaScript's toFixed for a positive number: the exact binary value, ties up."""
    return str(Decimal(value).quantize(Decimal(1).scaleb(-places), rounding=ROUND_HALF_UP))


def peak_share(measurement: dict[str, Any]) -> float | None:
    """Peak memory as a share of the frontier's in the same job; None without both peaks."""
    peak = measurement.get("peak_memory_bytes")
    frontier_peak = measurement.get("frontier_peak_memory_bytes")
    if peak is None or frontier_peak is None:
        return None
    return peak / frontier_peak


def score(measurement: dict[str, Any], objective: str = "memory") -> float | None:
    """What a season ranks candidates by, lower is better: the peak share for the memory
    season, the slow end of the time interval for the time season (None without the peaks)."""
    share = peak_share(measurement)
    if share is None:
        return None
    return share if objective == "memory" else float(measurement["upper95"])


def better_score(measurement: dict[str, Any], frontier_ratio: float, objective: str = "memory") -> bool:
    """A job that beats the frontier under its season's rule. Memory: at least 1% less memory in
    the same job, and no slower than the unmodified prover (frontier_ratio is the frontier's time
    as a share of the unmodified prover's). Time: at least 1% faster at the slow end of its
    interval, in no more memory than the frontier's."""
    share = peak_share(measurement)
    if share is None:
        return False
    if objective == "time":
        return measurement["upper95"] <= TIME_LIMIT and share <= MEMORY_CEILING
    return share <= MEMORY_LIMIT and measurement["upper95"] * frontier_ratio <= MAX_PINNED_RATIO


def _smaller_first(published_at: str) -> bool:
    return dt.datetime.fromisoformat(published_at.replace("Z", "+00:00")) >= SMALLER_FIRST_FROM


def _weighted_better_score(measurement: dict[str, Any]) -> bool:
    """The rule before smaller first; see SMALLER_FIRST_FROM."""
    peak = measurement.get("peak_memory_bytes")
    frontier_peak = measurement.get("frontier_peak_memory_bytes")
    return (peak is not None and frontier_peak is not None and measurement["upper95"] <= 1.10
            and (peak / frontier_peak) ** 0.75 * measurement["upper95"] ** 0.25 <= 0.97)


def _beats_frontier(result: dict[str, Any], published_at: str) -> bool:
    digest = result["campaign_digest"]
    if objective(digest) == "time":
        return better_score(result["measurement"], frontier_ratio(digest), "time")
    if _smaller_first(published_at):
        return better_score(result["measurement"], frontier_ratio(digest))
    return _weighted_better_score(result["measurement"])


def verdict(result: dict[str, Any], published_at: str) -> str:
    """The edge a measured whole-proof experiment published at `published_at` draws to its lead.
    Memory season: faster, or beating the frontier under the promotion rule of that day, supports
    it. Time season: faster in no more memory supports it; faster in more memory does not.
    Anything else valid refutes it against that frontier only."""
    if objective(result["campaign_digest"]) == "time":
        return "SUPPORTS" if _beats_frontier(result, published_at) else "REFUTES"
    return ("SUPPORTS" if result["status"] == "MEASURED_IMPROVEMENT"
            or _beats_frontier(result, published_at) else "REFUTES")


def experiment_text(result: dict[str, Any], published_at: str) -> tuple[str, str]:
    """(summary, finding) of a whole-proof experiment published at `published_at`: what one
    patch measured against one frontier. A refutation never reaches beyond that frontier (internal #343).
    The Worker writes the same text for an experiment it publishes now (whole-proof-graph.ts
    wholeProofExperimentText)."""
    measurement = result["measurement"]
    frontier = frontier_commit(result["campaign_digest"])[:8]
    measured = (f"The evaluator measured {_fixed(measurement['primary_ratio'])} of frontier "
                f"{frontier}'s time (95% CI {_fixed(measurement['lower95'])}-"
                f"{_fixed(measurement['upper95'])})")
    if "peak_memory_bytes" in measurement and "frontier_peak_memory_bytes" in measurement:
        measured += (f" and a peak of {_fixed(measurement['peak_memory_bytes'] / GIB, 2)} GiB "
                     f"against its {_fixed(measurement['frontier_peak_memory_bytes'] / GIB, 2)} "
                     "GiB in the same job")
    if objective(result["campaign_digest"]) == "time":
        if _beats_frontier(result, published_at):
            return ("The whole proof was measured faster than the frontier in no more memory.",
                    measured + "; the slow end of its interval was at least 1% faster than that "
                    "frontier and its peak stayed within the frontier's.")
        if peak_share(measurement) is not None and peak_share(measurement) > MEMORY_CEILING \
                and measurement["upper95"] <= TIME_LIMIT:
            return ("The whole proof was faster but needed more memory than the frontier.",
                    measured + "; it was faster, but its peak was above that frontier's, which "
                    "this season does not allow.")
        return ("The whole proof stayed valid but was not measured faster than the frontier.",
                measured + "; it was not at least 1% faster than that frontier, which says nothing "
                "about other frontiers.")
    if result["status"] == "MEASURED_IMPROVEMENT":
        return ("The whole proof was measured faster than the frontier.",
                measured + "; every session was at least 1% faster than that frontier.")
    if _beats_frontier(result, published_at):
        if not _smaller_first(published_at):
            return ("The whole proof scored better than the frontier.",
                    measured + "; weighting memory three times as much as time, it scored at "
                    "least 3% better than that frontier.")
        return ("The whole proof needed less memory than the frontier.",
                measured + "; it needed at least 1% less memory than that frontier and proved "
                "no slower than the unmodified prover.")
    return ("The whole proof stayed valid but was not measured faster than the frontier.",
            measured + "; it was not at least 1% faster than that frontier, which says nothing "
            "about other frontiers.")


def hosted_agent(job_id: str) -> str:
    return "hosted-agent-" + hashlib.sha256(job_id.encode("ascii")).hexdigest()[:24]


def graph_result(row: Any) -> dict[str, Any]:
    """The research graph attempt for one Worker row, or WholeProofResultError."""
    if not isinstance(row, dict) or set(row) != ROW_KEYS:
        raise WholeProofResultError("whole-proof result row has the wrong keys")
    job_id, state, raw = row["job_id"], row["state"], row["result_json"]
    if not isinstance(job_id, str) or not JOB_ID.fullmatch(job_id):
        raise WholeProofResultError("whole-proof result has an invalid job id")
    if state not in STATES:
        raise WholeProofResultError("whole-proof result is not a measured verdict")
    if not isinstance(row["reason_code"], str) or not REASON.fullmatch(row["reason_code"]):
        raise WholeProofResultError("whole-proof result has an invalid reason code")
    for key in ("campaign_digest", "result_digest", "patch_digest"):
        if not isinstance(row[key], str) or not HEX64.fullmatch(row[key]):
            raise WholeProofResultError(f"whole-proof result has an invalid {key}")
    if row["campaign_digest"] not in contract_digests():
        raise WholeProofResultError("whole-proof result names no published frontier contract")
    # Bounded to what a UTC datetime can hold (year 9999), so conversion never raises.
    if type(row["created_at"]) is not int or not 0 <= row["created_at"] < 253_402_300_800_000:
        raise WholeProofResultError("whole-proof result has an invalid creation time")
    model = row["model_label"]
    if model is not None and (not isinstance(model, str) or not 0 < len(model) <= 128):
        raise WholeProofResultError("whole-proof result has an invalid model label")
    if not isinstance(raw, str) or len(raw) > 2048:
        raise WholeProofResultError("whole-proof result content is invalid")
    digest = hashlib.sha256(f"{RESULT_DOMAIN}\0{raw}".encode("utf-8")).hexdigest()
    if digest != row["result_digest"]:
        raise WholeProofResultError("whole-proof result content contradicts its digest")
    try:
        score = json.loads(raw)
    except ValueError:
        raise WholeProofResultError("whole-proof result content is not JSON") from None
    if not isinstance(score, dict) or set(score) not in (RATIO_KEYS, RATIO_KEYS | MEMORY_KEYS):
        raise WholeProofResultError("whole-proof result content has the wrong keys")
    ratios = [score["lower95"], score["primary_ratio"], score["upper95"]]
    # A bounded float: a JSON integer too large for a float is refused, not raised.
    if not all(type(value) in {int, float} and abs(value) <= 1e6 and math.isfinite(value)
               and value > 0 for value in ratios) or ratios != sorted(ratios):
        raise WholeProofResultError("whole-proof result ratios are invalid")
    if any(type(score[key]) is not int or not 0 < score[key] <= 2 ** 53
           for key in MEMORY_KEYS & set(score)):
        raise WholeProofResultError("whole-proof result peaks are invalid")
    if state == "MEASURED_IMPROVEMENT" and score["upper95"] >= 1:
        raise WholeProofResultError("a measured improvement must sit entirely below 1")
    created = dt.datetime.fromtimestamp(row["created_at"] / 1000, tz=dt.timezone.utc)
    return {
        "attempt_id": job_id,
        "created_at": created.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "campaign_id": season_of(row["campaign_digest"]).campaign_id,
        "campaign_digest": row["campaign_digest"],
        "candidate_id": "whole-proof-job-" + hashlib.sha256(job_id.encode("ascii")).hexdigest()[:24],
        "agent_id": hosted_agent(job_id),
        "agent_model": model or "self-reported model unavailable",
        "patch_digest": row["patch_digest"],
        "status": state,
        "reason_code": row["reason_code"],
        "record_digest": row["result_digest"],
        "evidence_class": "MEASURED_ATTEMPT",
        "measurement": {key: score[key] for key in
                        ("primary_ratio", "lower95", "upper95", *sorted(MEMORY_KEYS))
                        if key in score},
    }




def _encode(row: dict[str, Any]) -> bytes:
    return json.dumps(row, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode() + b"\n"


def results_path(graph: Path) -> Path:
    """The retained whole-proof rows beside the research graph that binds them."""
    return graph.with_name(RESULTS_NAME)


def load_rows(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    for number, line in enumerate(path.read_bytes().splitlines(keepends=True), 1):
        if len(line) > MAX_ROW_BYTES:
            raise WholeProofResultError(f"{path}:{number} exceeds the row limit")
        try:
            row = json.loads(line)
        except ValueError:
            raise WholeProofResultError(f"{path}:{number} is not JSON") from None
        if _encode(row) != line:
            raise WholeProofResultError(f"{path}:{number} is not canonical")
        graph_result(row)
        if row["job_id"] in seen:
            raise WholeProofResultError(f"{path}:{number} repeats job {row['job_id'][:8]}")
        seen.add(row["job_id"])
        rows.append(row)
    return rows


def merge(path: Path, rows: Iterable[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """(every row, rows not yet retained), refusing one that contradicts a retained row."""
    retained = {row["job_id"]: row for row in load_rows(path)}
    added = []
    for row in rows:
        graph_result(row)
        prior = retained.get(row["job_id"])
        if prior is not None:
            if prior != row:
                raise WholeProofResultError(f"job {row['job_id'][:8]} changed since it was retained")
            continue
        retained[row["job_id"]] = row
        added.append(row)
    return list(retained.values()), added


def retain(path: Path, rows: Iterable[dict[str, Any]]) -> int:
    """Append rows not yet retained. Rows are append-only: a job's retained bytes never
    change, so a replay reads exactly what an earlier import validated."""
    _, added = merge(path, rows)
    if added:
        temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
        try:
            existing = path.read_bytes() if path.exists() else b""
            temporary.write_bytes(existing + b"".join(_encode(row) for row in added))
            with temporary.open("rb") as handle:
                os.fsync(handle.fileno())
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)
    return len(added)

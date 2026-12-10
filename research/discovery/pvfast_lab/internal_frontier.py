"""The frontier a whole-proof contract times patches against (docs/FRONTIER_PROMOTION.md).

A rotation moves the evaluator's baseline from the pinned commit to a promoted frontier.
Its campaign digest is the SHA-256 of the canonical record below, so a contract names
exactly one frontier, and the promotion script can check which frontier a result was
measured against.
"""
from __future__ import annotations

import dataclasses
import hashlib
import json
import math
import re
from typing import Any

SCHEMA = "provably.fast/whole-proof-frontier/1"
CAMPAIGN_ID = "stwo-privacy-whole-proof-internal-v1"
# The first contract timed patches against the pinned commit itself. Its campaign digest
# predates frontier records, so it is named here rather than derived.
PINNED_CAMPAIGN_DIGEST = "e2a6c0231f00ffdbabd82f956b4603f152a81a1d4c5254f1ce1f1b135e3f2409"
# A frontier commit states its time vs the unmodified prover in this message trailer.
RATIO_TRAILER = "Frontier-Ratio"

def record(*, base_commit: str, frontier_commit: str, patch_sha256: str, job: str | None,
           ratio: float, campaign_id: str = CAMPAIGN_ID) -> dict[str, Any]:
    return {"schema": SCHEMA, "campaign_id": campaign_id, "base_commit": base_commit,
            "frontier_commit": frontier_commit, "frontier_patch_sha256": patch_sha256,
            "frontier_job": job, "frontier_ratio": ratio}


def canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def campaign_digest(frontier: dict[str, Any]) -> str:
    return hashlib.sha256(canonical(frontier)).hexdigest()


# A season: one campaign of whole-proof jobs, with its own base, its own frontier branch in
# the fork, its own published history and its own promotion objective. The memory season
# (2026-09-28 to 2026-10-12) scores peak memory and guards time; the provable-security season
# started from the memory frontier at 90 provable bits (internal issue #629), the 100-bit season from its
# frontier with proof of work before the DEEP and batching challenges, and the mainnet season
# (step three) from the 100-bit season's last frontier at StarkWare's own settings. All three
# score time and guard memory. Published records keep the verdict of their own season
# (whole_proof_graph).
@dataclasses.dataclass(frozen=True)
class Season:
    campaign_id: str
    branch: str
    history_name: str
    objective: str
    # The unmodified prover of the season: a StarkWare commit for the memory season, the pinned
    # 90-bit, 100-bit and mainnet trees for the others. Exactly one season's base is the active
    # source policy's.
    base_commit: str
    # The contract that timed patches against the base itself, when one existed.
    base_campaign_digest: str | None
    # The patch that contract's frontier was built from, when it had one (a season's first
    # rotation builds its base with the layout-only no-op control, frontier_autopilot.CONTROLS).
    base_patch_sha256: str | None = None


MEMORY_SEASON = Season(
    campaign_id=CAMPAIGN_ID, branch="provably-fast-frontier", history_name="frontier-history.json",
    objective="memory", base_commit="dd1787bc9748f0afbbede34f47f91bbef64f6f6d",
    base_campaign_digest=PINNED_CAMPAIGN_DIGEST)
# The provable season's first contract times patches against its base built with the layout-only
# no-op control (frontier_autopilot.CONTROLS["noop"]), since a rotation builds a frontier from a
# non-empty patch; the control adds one black_box line and nothing else. No job promoted it.
PROVABLE_BASE_COMMIT = "1d7c6f752d286a765e4f551c976140c8ad7b024a"
PROVABLE_BASE_PATCH_SHA256 = "4d4cd26c4f034557bc1d3ed689284c65dbc36e22375aca0f3a0b4032f4ef796c"
PROVABLE_SEASON = Season(
    campaign_id="stwo-privacy-provable-whole-proof-v1", branch="provable-season",
    history_name="frontier-history-provable.json", objective="time",
    base_commit=PROVABLE_BASE_COMMIT, base_campaign_digest=campaign_digest(record(
        base_commit=PROVABLE_BASE_COMMIT, frontier_commit=PROVABLE_BASE_COMMIT,
        patch_sha256=PROVABLE_BASE_PATCH_SHA256, job=None, ratio=1.0,
        campaign_id="stwo-privacy-provable-whole-proof-v1")),
    base_patch_sha256=PROVABLE_BASE_PATCH_SHA256)
# The 100-bit season: the provable season's frontier 8d458c53 (056f162c) with a 12-bit proof of
# work before the DEEP and batching challenges of both proofs, which lifts the statement from 90
# to 100 provable bits in soundcalc's unique decoding regime at the same speed. Its first contract
# times patches against this base with the no-op control, as the provable season's did.
PROVABLE_100_CAMPAIGN_ID = "stwo-privacy-provable-100-whole-proof-v1"
PROVABLE_100_BASE_COMMIT = "d6276445fc581908f10908294dc5c4638fc1766c"
PROVABLE_100_BASE_PATCH_SHA256 = "e9034ca0c2bfef852deb9420cf3cfdd119f27f9c417ef777a2ae1bf6e5265cfd"
PROVABLE_100_SEASON = Season(
    campaign_id=PROVABLE_100_CAMPAIGN_ID, branch="provable-100-season",
    history_name="frontier-history-provable-100.json", objective="time",
    base_commit=PROVABLE_100_BASE_COMMIT, base_campaign_digest=campaign_digest(record(
        base_commit=PROVABLE_100_BASE_COMMIT, frontier_commit=PROVABLE_100_BASE_COMMIT,
        patch_sha256=PROVABLE_100_BASE_PATCH_SHA256, job=None, ratio=1.0,
        campaign_id=PROVABLE_100_CAMPAIGN_ID)),
    base_patch_sha256=PROVABLE_100_BASE_PATCH_SHA256)
# The mainnet season (step three): the 100-bit season's last frontier 501c2958 (84fd195b) with the
# statement back at StarkWare's own settings, the consts of its dd1787bc: blowup 8 and 23 queries
# for the Cairo proof, blowup 4 and 35 for the recursion circuit. Every earlier record kept proofs
# byte-identical, so this base makes unmodified Stwo's exact proofs, which Starknet accepts today,
# and so does every record after it. Its first contract times patches against this base with the
# no-op control, as the provable seasons' did.
MAINNET_CAMPAIGN_ID = "stwo-privacy-mainnet-whole-proof-v1"
MAINNET_BASE_COMMIT = "9df00f2249b61849be69cc14942742d0c1f81ad2"
MAINNET_BASE_PATCH_SHA256 = "e61deb93c682ce8807fd4f492a063e0b9fd3cb45fef1d5167b519be7ec189d7b"
MAINNET_SEASON = Season(
    campaign_id=MAINNET_CAMPAIGN_ID, branch="mainnet-season",
    history_name="frontier-history-mainnet.json", objective="time",
    base_commit=MAINNET_BASE_COMMIT, base_campaign_digest=campaign_digest(record(
        base_commit=MAINNET_BASE_COMMIT, frontier_commit=MAINNET_BASE_COMMIT,
        patch_sha256=MAINNET_BASE_PATCH_SHA256, job=None, ratio=1.0,
        campaign_id=MAINNET_CAMPAIGN_ID)),
    base_patch_sha256=MAINNET_BASE_PATCH_SHA256)
SEASONS: tuple[Season, ...] = (MEMORY_SEASON, PROVABLE_SEASON, PROVABLE_100_SEASON, MAINNET_SEASON)
OBJECTIVES = frozenset(season.objective for season in SEASONS)


def season_by_id(campaign_id: str) -> Season:
    for season in SEASONS:
        if season.campaign_id == campaign_id:
            return season
    raise FrontierCommitError(f"no season is campaign {campaign_id}")


def season_by_branch(branch: Any) -> Season:
    for season in SEASONS:
        if season.branch == branch:
            return season
    raise FrontierCommitError("frontier history names another repository or branch")


def active_season() -> Season:
    """The season whose base is the active source policy's pinned commit."""
    pinned = pinned_base()
    matching = [season for season in SEASONS if season.base_commit == pinned]
    if len(matching) != 1:
        raise FrontierCommitError(f"{len(matching)} seasons start from the pinned commit {pinned[:8]}")
    return matching[0]


# Promotions since frontier history name the job, its patch and its write-up in trailers
# of the frontier commit, next to the ratio, so nothing reads the message prose.
JOB_TRAILER = "Frontier-Job"
PATCH_TRAILER = "Frontier-Patch-SHA256"
WRITE_UP_TRAILER = "Frontier-Write-Up"
TRAILER_LINE = re.compile(r"([A-Za-z][A-Za-z0-9-]*): (\S.*)")
JOB_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
HEX64 = re.compile(r"[0-9a-f]{64}")
WRITE_UP = re.compile(r"bt1_[0-9a-f]{24}")
RATIO_TEXT = re.compile(r"[0-9]+(?:\.[0-9]+)?(?:e-?[0-9]+)?")
# A commit that completes an earlier frontier commit's tree for the same promotion names it in
# this trailer, beside that promotion's own trailers. promote_frontier.py once left out a file
# the patch adds (955d1aed, 2026-10-09), and the frontier branch refuses force pushes, so the
# repair sits on top of the commit it completes.
REPAIRS_TRAILER = "Frontier-Repairs"
# A commit that takes back the promotion before it names it in this trailer, and holds the tree of
# the frontier before that promotion. The evaluator never rotated onto it: the rotation's controls
# showed the promoted prover's own proof naming another statement than the pinned one, so no
# rotation could pass but by luck (frontier_autopilot, 3a178bb8 on 2026-10-15). The branch refuses
# force pushes, so the revert sits on top of the commit it takes back.
REVERTS_TRAILER = "Frontier-Reverts"
HEX40 = re.compile(r"[0-9a-f]{40}")
HISTORY_REPOSITORY = "https://github.com/starknet-innovation/proving"
HISTORY_BRANCH = "provably-fast-frontier"

# Frontier commits promoted before the trailers existed (896dc540 was promoted by
# decision, not by promote_frontier.py; it, 1d7b5ab8 and 02c9df37 name no write-up): what
# each one's message states, declared once. A ratio is listed only where the commit stated it exactly; the others
# were never timed against, so no contract names them. generate_frontier_history.py
# refuses an entry whose job or patch digest its commit's message does not contain.
LEGACY_FRONTIERS: dict[str, dict[str, Any]] = {
    "36cb4ba981aeabc205741b66c11089daa576af0e": {
        "job": None, "patch_sha256":
        "d8e7d84c9b8568d9226e3d57829c0a83dd4cf9b0be93daf7b9a753f7ea487e40",
        "ratio": None, "write_up": None},
    "69b8b037807b7a7a4cd452a373fe2d37af82923d": {
        "job": "af5e6e44-0915-4dc8-b2df-9f86ce0959ff", "patch_sha256":
        "0330b0792e1969e3eb4600277e416b0ac0200e8b14717c295c8cfeaca3a1d865",
        "ratio": None, "write_up": "bt1_b22ab32898229cf36a22d204"},
    "c38b7e27d70c68e94283b6cde350059ed571eea1": {
        "job": "635b081f-fb31-4551-bfe1-d7888bd27277", "patch_sha256":
        "f9182fcbe4ffe6d07603982f988f9d709d631c2a7592ea1c17d94a88df80816f",
        "ratio": None, "write_up": "bt1_c06087c3b2d28c738cb9fce2"},
    "74cca4d43b1de003c0194a9c85fb781cdc42519e": {
        "job": "a6197744-dd41-46de-bfc3-47ebbd4d8487", "patch_sha256":
        "cab9d621e2aa9ddf54e2ce306f918d19fdef8c36d81c442621085f72e7e1bfbe",
        "ratio": 0.737330307257815, "write_up": "bt1_7609bc58b85c2c5f0fa2f0cd"},
    "896dc540514239f0cfe9e725a38ce056a87b8a1e": {
        "job": "05aa16a2-437b-44f6-b150-78e89e59ffb5", "patch_sha256":
        "c61d99e2ddba83e70ccf9e4717ce906139d56dcc5fe4c4860f2dd12ca2daa9af",
        "ratio": 0.7328966780941185, "write_up": None},
    "1d7b5ab8e52f53601584b612e0f95ae485c337da": {
        "job": "33b2230a-4913-4344-9184-1f3e8108bc02", "patch_sha256":
        "34e8d4ce6f1c9c3c1e04555c4ff2af3d60bc832bbda58b314f0033c26e291189",
        "ratio": 0.6933588645722356, "write_up": None},
    "02c9df373dbe1e79b6f0b37d8254808b6fbea26c": {
        "job": "61402139-caf7-40a4-b801-b3c42f6d4ff9", "patch_sha256":
        "8a447927de654cd4752eeba78fe26c4ff91fb8bfb51601856ae2075a8e49de94",
        "ratio": 0.678073642326719, "write_up": None},
}


class FrontierCommitError(ValueError):
    pass


def trailers(message: str) -> dict[str, str]:
    """The message's final paragraph as git trailers, or {} when it is not a trailer block.

    Each key may appear once, compared case-insensitively as git does: a repeated
    Frontier-* key is ambiguous and fails closed.
    """
    block = message.strip().split("\n\n")[-1].splitlines()
    matches = [TRAILER_LINE.fullmatch(line) for line in block]
    if not block or not all(matches):
        return {}
    found: dict[str, str] = {}
    seen: set[str] = set()
    for match in matches:
        key, value = match.group(1), match.group(2)
        if key.lower().startswith("frontier-") and key.lower() in seen:
            raise FrontierCommitError(f"repeated {key} trailer")
        seen.add(key.lower())
        found.setdefault(key, value)
    return found


def commit_facts(commit: str, message: str) -> dict[str, Any] | None:
    """What a frontier commit promoted: its job, patch digest, exact ratio and write-up.

    Trailers win; a commit from before them falls back to LEGACY_FRONTIERS. None means
    the commit states no promotion.
    """
    found = trailers(message)
    if JOB_TRAILER not in found:
        return dict(LEGACY_FRONTIERS[commit]) if commit in LEGACY_FRONTIERS else None
    facts = {"job": found[JOB_TRAILER], "patch_sha256": found.get(PATCH_TRAILER),
             "ratio": found.get(RATIO_TRAILER), "write_up": found.get(WRITE_UP_TRAILER)}
    if not JOB_ID.fullmatch(facts["job"]):
        raise FrontierCommitError(f"{JOB_TRAILER} is not a job id")
    if facts["patch_sha256"] is None or not HEX64.fullmatch(facts["patch_sha256"]):
        raise FrontierCommitError(f"{PATCH_TRAILER} is missing or not a SHA-256")
    if facts["write_up"] is not None and not WRITE_UP.fullmatch(facts["write_up"]):
        raise FrontierCommitError(f"{WRITE_UP_TRAILER} is not a thread id")
    # promote_frontier.py always writes the ratio; a promotion without one is malformed.
    if facts["ratio"] is None:
        raise FrontierCommitError(f"{RATIO_TRAILER} is missing")
    facts["ratio"] = parse_ratio(facts["ratio"])
    return facts


def repaired_commit(message: str) -> str | None:
    """The frontier commit this one repairs (its Frontier-Repairs trailer), None for a promotion."""
    value = trailers(message).get(REPAIRS_TRAILER)
    if value is not None and not HEX40.fullmatch(value):
        raise FrontierCommitError(f"{REPAIRS_TRAILER} is not a full commit")
    return value


def reverted_commit(message: str) -> str | None:
    """The frontier commit this one takes back (its Frontier-Reverts trailer), None otherwise."""
    found = trailers(message)
    value = found.get(REVERTS_TRAILER)
    if value is None:
        return None
    if not HEX40.fullmatch(value):
        raise FrontierCommitError(f"{REVERTS_TRAILER} is not a full commit")
    if JOB_TRAILER in found or REPAIRS_TRAILER in found:
        raise FrontierCommitError(f"a {REVERTS_TRAILER} commit promotes and repairs nothing")
    return value


def parse_ratio(text: str) -> float:
    if not RATIO_TEXT.fullmatch(text):
        raise FrontierCommitError(f"{RATIO_TRAILER} is not a plain decimal number")
    ratio = float(text)
    if not math.isfinite(ratio) or not 0 < ratio <= 1:
        raise FrontierCommitError(f"{RATIO_TRAILER} must be in (0, 1]")
    return ratio


HISTORY_SCHEMA = "provably.fast/frontier-history/1"
FRONTIER_KEYS = {"commit", "parent", "job", "patch_sha256", "ratio", "write_up",
                 "campaign_digest"}


def history_entry(*, base_commit: str, commit: str, parent: str | None,
                  facts: dict[str, Any] | None, season: Season = MEMORY_SEASON) -> dict[str, Any]:
    """One frontier: what it promoted and, when its ratio is exact, the campaign digest a
    contract timing patches against it carries. The base is the season's unmodified prover."""
    if facts is None:
        return {"commit": commit, "parent": parent, "job": None, "patch_sha256": None,
                "ratio": 1.0, "write_up": None, "campaign_digest": season.base_campaign_digest}
    digest = None
    if facts["job"] is not None and facts["ratio"] is not None:
        digest = campaign_digest(record(
            base_commit=base_commit, frontier_commit=commit,
            patch_sha256=facts["patch_sha256"], job=facts["job"], ratio=facts["ratio"],
            campaign_id=season.campaign_id))
    return {"commit": commit, "parent": parent, **facts, "campaign_digest": digest}


def pinned_base() -> str:
    """The pinned commit of the active internal source policy, as rotation reads it."""
    from .internal_source_policy import load_internal_policy

    return load_internal_policy().commit


def _valid_facts(commit: str, facts: dict[str, Any]) -> bool:
    """A declared legacy frontier exactly as declared; any later one complete and typed."""
    if commit in LEGACY_FRONTIERS:
        return facts == LEGACY_FRONTIERS[commit]
    ratio = facts["ratio"]
    return (isinstance(facts["job"], str) and bool(JOB_ID.fullmatch(facts["job"]))
            and isinstance(facts["patch_sha256"], str) and bool(HEX64.fullmatch(facts["patch_sha256"]))
            and (facts["write_up"] is None
                 or (isinstance(facts["write_up"], str) and bool(WRITE_UP.fullmatch(facts["write_up"]))))
            and type(ratio) is float and math.isfinite(ratio) and 0 < ratio <= 1)


def check_history(history: Any, *, base_commit: str | None = None) -> list[dict[str, Any]]:
    """Refuse a frontier history that is not its season's branch of the fork as one first-parent
    chain from the season's base, whose entries are not as declared or complete, or whose
    campaign digests do not recompute from its own entries."""
    if not isinstance(history, dict) or set(history) != {
            "schema", "repository", "branch", "base_commit", "frontiers"}:
        raise FrontierCommitError("frontier history has the wrong keys")
    if history["schema"] != HISTORY_SCHEMA:
        raise FrontierCommitError("frontier history has the wrong schema")
    if history["repository"] != HISTORY_REPOSITORY:
        raise FrontierCommitError("frontier history names another repository or branch")
    season = season_by_branch(history["branch"])
    if history["base_commit"] != (season.base_commit if base_commit is None else base_commit):
        raise FrontierCommitError("frontier history starts from another base than the season's")
    frontiers = history["frontiers"]
    if not isinstance(frontiers, list) or not frontiers:
        raise FrontierCommitError("frontier history lists no frontiers")
    base = history["base_commit"]
    if season is MEMORY_SEASON and base == season.base_commit:
        # The declared frontiers are the fork's history: they open the chain, in order,
        # so dropping, inserting or reordering one fails here, not only against the fork.
        declared = list(LEGACY_FRONTIERS)
        if [entry.get("commit") if isinstance(entry, dict) else None
                for entry in frontiers[1:len(declared) + 1]] != declared:
            raise FrontierCommitError("frontier history does not open with the declared frontiers")
    previous = None
    seen_jobs = set()
    for entry in frontiers:
        if not isinstance(entry, dict) or set(entry) != FRONTIER_KEYS:
            raise FrontierCommitError("a frontier entry has the wrong keys")
        if not isinstance(entry["commit"], str) or not re.fullmatch(r"[0-9a-f]{40}", entry["commit"]):
            raise FrontierCommitError("a frontier entry has an invalid commit")
        if entry["parent"] != previous:
            raise FrontierCommitError(f"frontier {entry['commit'][:8]} does not extend the one before")
        if previous is None:
            if entry["commit"] != base:
                raise FrontierCommitError("frontier history does not start at the pinned base")
            facts = None
        else:
            facts = {key: entry[key] for key in ("job", "patch_sha256", "ratio", "write_up")}
            if not _valid_facts(entry["commit"], facts):
                raise FrontierCommitError(f"frontier {entry['commit'][:8]} is incomplete or not as declared")
            if facts["job"] is not None:
                if facts["job"] in seen_jobs:
                    raise FrontierCommitError(f"job {facts['job'][:8]} promoted twice")
                seen_jobs.add(facts["job"])
        if entry != history_entry(base_commit=base, commit=entry["commit"], parent=entry["parent"],
                                  facts=facts, season=season):
            raise FrontierCommitError(f"frontier {entry['commit'][:8]} does not recompute")
        previous = entry["commit"]
    return frontiers

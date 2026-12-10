from __future__ import annotations

import copy
import datetime as dt
import fcntl
import hashlib
import io
import json
import math
import os
import re
import stat
from pathlib import Path
from typing import Any, Iterable, Sequence

# A whole-proof result names one of these campaigns, one per season (internal_frontier.SEASONS).
# whole_proof_graph is imported only when such a result appears, so modules that load this
# validator (the activation signer bundle among them) do not depend on it.
WHOLE_PROOF_CAMPAIGN_ID = "stwo-privacy-whole-proof-internal-v1"
WHOLE_PROOF_CAMPAIGN_IDS = frozenset({WHOLE_PROOF_CAMPAIGN_ID, "stwo-privacy-provable-whole-proof-v1",
                                      "stwo-privacy-provable-100-whole-proof-v1",
                                      "stwo-privacy-mainnet-whole-proof-v1"})


def is_whole_proof(result: dict[str, Any]) -> bool:
    return result.get("campaign_id") in WHOLE_PROOF_CAMPAIGN_IDS


# A graph-only campaign (internal #461) defines a research graph and nothing an evaluator runs: it
# carries no commands, edit surface or measurement policy, so none can be invented for it.
# It names the evaluator campaign whose results its experiments bind, and only the
# whole-proof campaign is supported. Reproductions need a measurement tolerance it lacks.
# The mathematics graph (internal #535) names none (null): nothing is measured there, so it holds no
# experiments either, and no evaluator path can ever read it.
GRAPH_CAMPAIGN_SCHEMA = "provably.fast/research-graph-campaign/1"
GRAPH_CAMPAIGN_KEYS = frozenset(
    {"schema", "campaign_id", "title", "truth_label", "evaluator_campaign_id"})


def is_graph_only_campaign(campaign: Any) -> bool:
    return isinstance(campaign, dict) and campaign.get("schema") == GRAPH_CAMPAIGN_SCHEMA


def binds_no_results(campaign: Any) -> bool:
    """A graph-only campaign that names no evaluator (internal #535): it binds no results at all."""
    return is_graph_only_campaign(campaign) and campaign.get("evaluator_campaign_id") is None


def validate_graph_campaign(campaign: Any) -> dict[str, Any]:
    if not is_graph_only_campaign(campaign) or set(campaign) != GRAPH_CAMPAIGN_KEYS:
        raise ResearchGraphError("graph campaign has unexpected fields")
    _safe_id(campaign["campaign_id"], "graph campaign_id")
    if campaign["campaign_id"] == campaign["evaluator_campaign_id"]:
        raise ResearchGraphError("graph campaign_id must differ from its evaluator campaign")
    if campaign["evaluator_campaign_id"] is not None \
            and campaign["evaluator_campaign_id"] not in WHOLE_PROOF_CAMPAIGN_IDS:
        raise ResearchGraphError("graph campaign names an unsupported evaluator campaign")
    if campaign["truth_label"] != "RESEARCH_ONLY_NOT_PROMOTED":
        raise ResearchGraphError("graph campaign truth_label must be RESEARCH_ONLY_NOT_PROMOTED")
    if not isinstance(campaign["title"], str) or not 0 < len(campaign["title"]) <= 200:
        raise ResearchGraphError("invalid graph campaign title")
    return campaign


# The evaluator results a graph's whole-proof experiments bind are retained beside the
# graph file (whole_proof_graph.retain), so every reader of that graph binds them.
WHOLE_PROOF_RESULTS_NAME = "whole-proof-results.jsonl"


def with_store_attempts(results: Sequence[dict[str, Any]], graph_path: Path) -> list[dict[str, Any]]:
    """`results` plus the whole-proof results retained beside `graph_path`. A retained
    row for an attempt already in `results` must carry the same digest."""
    store = Path(graph_path).with_name(WHOLE_PROOF_RESULTS_NAME)
    if not store.exists():
        return list(results)
    from .whole_proof_graph import WholeProofResultError, graph_result, load_rows

    known = {result["attempt_id"]: result for result in results}
    attempts = list(results)
    try:
        for row in load_rows(store):
            result = graph_result(row)
            prior = known.get(result["attempt_id"])
            if prior is None:
                attempts.append(result)
            elif prior.get("record_digest") != result["record_digest"]:
                raise ResearchGraphError("a retained whole-proof result contradicts a known attempt")
    except WholeProofResultError as exc:
        raise ResearchGraphError(f"retained whole-proof results are invalid: {exc}") from exc
    return attempts


# The graph envelope, graph digest and site projection stay v1; only
# individual records carry schema_version 2 (RESEARCH_GRAPH_V2.md).
GRAPH_SCHEMA_VERSION = 1
RECORD_SCHEMA_VERSION_V2 = 2
RECORD_ID_DOMAINS = {
    1: "provably.fast/research-record/v1",
    2: "provably.fast/research-record/v2",
}
MAX_EDGE_NOTE_CHARS = 240
MAX_SUBMITTER_NOTE_CHARS = 800
MAX_RECORD_BIOMES = 8
MAX_EXTERNAL_CLAIMS = 16
MAX_EXTERNAL_CLAIM_CHARS = 600
CONTRIBUTOR_RE = re.compile(r"^github-[1-9][0-9]{0,15}$")
BIOME_ID_RE = re.compile(r"^bim1_[0-9a-f]{64}$")
THREAD_ID_RE = re.compile(r"^bt1_[0-9a-f]{24}$")
POST_ID_RE = re.compile(r"^bp1_[0-9a-f]{24}$")
PROVENANCE_ASSURANCES = frozenset({"SELF_REPORTED", "CLIENT_OBSERVED", "PROVIDER_ATTESTED"})
GRAPH_TRUTH_LABEL = "RESEARCH_ONLY_NOT_PROMOTED"
MAX_GRAPH_BYTES = 8 * 1024 * 1024
MAX_GRAPH_LINE_BYTES = 128 * 1024
MAX_GRAPH_RECORDS = 10_000
MAX_GRAPH_NESTING = 64
RECORD_ID_RE = re.compile(r"^rgr1_[0-9a-f]{64}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
GIT_COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$")
MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 .:_/+~-]{0,127}$")
RFC3339_UTC_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$"
)
LOCAL_PATH_PATTERNS = (
    re.compile(r"(?i)\bfile://(?:localhost)?/[^\s<>'\"`]+"),
    # A Unix absolute path has a named first directory and a second slash (/opt/x, ~/x/y). A bare
    # slash after other text is mathematics or a route, not a path: (n − k + 2)/(A − k + 1),
    # n²/η and provably.fast/#/c/... all passed for paths before 2026-10-09, and math records lost
    # to it after waiting for admission.
    re.compile(r"(?<![A-Za-z0-9:/#])/[A-Za-z0-9._~-]+/[^\s<>'\"`]*"),
    re.compile(r"(?<![A-Za-z0-9])[A-Za-z]:[\\/][^\s<>'\"`]+"),
    re.compile(r"(?<!\\)\\\\[^\\\s]+\\[^\\\s]+(?:\\[^\s<>'\"`]*)?"),
)
REDACTED_LOCAL_PATH = "[redacted-local-path]"

RECORD_TYPES = frozenset(
    {
        "HUMAN_SEED",
        "HUMAN_INTERVENTION",
        "LEAD",
        "EXPERIMENT",
        "REPRODUCTION",
        "FINALIST_HANDOFF",
        "MEMORY_CAPSULE",
    }
)
DISCUSSION_TYPES = frozenset(
    {"DISCUSSION_THREAD", "DISCUSSION_OUTCOME", "DISCUSSION_REPLY"}
)
RECORD_TYPES_V2 = RECORD_TYPES | {"SOURCE"} | DISCUSSION_TYPES
# Discussion records carry no post text anywhere: the body stays in D1 and only
# its digest enters the graph, so their title and summary are fixed per type
# and erasing a post never needs to touch the graph (internal #349).
DISCUSSION_TEXT = {
    "DISCUSSION_THREAD": ("Discussion thread", "Post content is retained off-graph and can be erased."),
    "DISCUSSION_REPLY": ("Discussion reply", "Post content is retained off-graph and can be erased."),
    "DISCUSSION_OUTCOME": ("Discussion outcome", "Post content is retained off-graph and can be erased."),
}
NON_DISCUSSION_TYPES_V2 = RECORD_TYPES_V2 - DISCUSSION_TYPES
SOURCE_SCHEMES = frozenset({"DOI", "ARXIV", "URL", "GIT_COMMIT"})
# What snapshot_digest hashes is fixed by the scheme (internal #348): a commit ID is
# already content-addressed, DOI and arXiv hash the canonical metadata record,
# and a URL hashes the retrieved bytes. Recording the basis makes a digest
# self-describing, and pinning it to the scheme leaves one valid encoding.
DIGEST_BASIS_BY_SCHEME = {
    "GIT_COMMIT": "COMMIT_ID",
    "DOI": "METADATA",
    "ARXIV": "METADATA",
    "URL": "BYTES",
}
DIGEST_BASES = frozenset(DIGEST_BASIS_BY_SCHEME.values())
SOURCE_VALUE_RES = {
    "DOI": re.compile(r"^10\.[0-9]{4,9}/[!-~]{1,200}$"),
    "ARXIV": re.compile(r"^[0-9]{4}\.[0-9]{4,5}(?:v[0-9]{1,3})?$"),
    "URL": re.compile(r"^https?://[!-~]{1,2000}$"),
    "GIT_COMMIT": re.compile(r"^[0-9a-f]{40}$"),
}


def source_key(source_id: dict[str, str]) -> tuple[str, str]:
    """The identity a graph holds one SOURCE for (internal #348). DOIs are
    case-insensitive by definition, and an arXiv ID names one paper whatever
    its version suffix; every other value compares exactly."""
    scheme, value = source_id["scheme"], source_id["value"]
    if scheme == "DOI":
        value = value.lower()
    elif scheme == "ARXIV":
        value = value.partition("v")[0]
    return scheme, value


def source_commit_digest(commit: str) -> str:
    """A commit ID is already content-addressed, so nothing is fetched: its
    snapshot digest is the SHA-256 of the ID itself, checkable offline."""
    return hashlib.sha256(commit.encode("ascii")).hexdigest()


DISCUSSION_BODY_DOMAIN = "provably.fast/discussion-body/v1"


def discussion_body_digest(content: dict[str, Any]) -> str:
    """The ``body_digest`` of a discussion record (internal #349).

    ``content`` is the retained bulletin content, as stored in D1, with only
    string or null values (so no number formatting enters the encoding):

    - thread: ``kind, thread_id, post_id`` (the opening post), ``title, body,
      parts_json``;
    - reply: ``kind, thread_id, post_id, parent_post_id, body, parts_json``;
    - outcome: ``kind, thread_id, outcome_id, work_state, release_id, summary,
      credit_json, evidence_json``;

    where ``kind`` is the record type. The Worker computes the same digest
    (``services/auth/src/discussion.ts``) from D1 when it writes the record.
    """
    if not isinstance(content, dict) or any(
        value is not None and not isinstance(value, str) for value in content.values()
    ):
        raise ResearchGraphError("discussion content must map names to strings or null")
    return _domain_digest(DISCUSSION_BODY_DOMAIN, content)


def select_campaign_rows(
    rows: Sequence[Any], campaign: dict[str, Any]
) -> list[Any]:
    """Select one campaign from a shared retained store without hiding malformed rows."""
    expected = campaign["campaign_id"]
    return [
        row
        for row in rows
        if not (
            type(row) is dict
            and type(row.get("campaign_id")) is str
            and row["campaign_id"] != expected
        )
    ]


ROLES = frozenset(
    {
        "HUMAN",
        "SEEDED_EXPLORER",
        "OPEN_EXPLORER",
        "ADVERSARIAL_FALSIFIER",
        "BLIND_EXPLORER",
        "REPRODUCER",
        "SYNTHESIZER",
    }
)
AGENT_ROLES = ROLES - {"HUMAN"}
# Unified v2 vocabulary (RESEARCH_GRAPH_V2.md). Graph author roles keep their
# validator and coordinator semantics and are not renamed; the credit
# vocabularies below replace CRediT, bulletin and /people names, which stay
# only as read aliases for v1 data.
CONTRIBUTION_TYPES = frozenset(
    {"SEED", "LEAD", "EXPERIMENT", "REPRODUCTION", "SOURCE", "DISCUSSION", "CURATION"}
)
CREDIT_ROLES = frozenset(
    {
        "ORIGINATOR",
        "EXPLORER",
        "IMPLEMENTER",
        "TESTER",
        "FALSIFIER",
        "REPRODUCER",
        "REVIEWER",
        "STEWARD",
        "SOURCER",
        "HELPER",
    }
)
CONTRIBUTION_TYPE_BY_RECORD_TYPE = {
    "HUMAN_SEED": "SEED",
    "HUMAN_INTERVENTION": "CURATION",
    "LEAD": "LEAD",
    "EXPERIMENT": "EXPERIMENT",
    "REPRODUCTION": "REPRODUCTION",
    "FINALIST_HANDOFF": "CURATION",
    "MEMORY_CAPSULE": "CURATION",
    "SOURCE": "SOURCE",
    "DISCUSSION_THREAD": "DISCUSSION",
    "DISCUSSION_OUTCOME": "DISCUSSION",
    "DISCUSSION_REPLY": "DISCUSSION",
}
# Every term in the five v1 vocabularies, mapped onto the unified lists. The
# vocabulary test pins these keys to the live sources so no term is unmapped.
VOCABULARY_V2 = {
    "graph_record_types": CONTRIBUTION_TYPE_BY_RECORD_TYPE,
    "graph_author_roles": {role: role for role in sorted(ROLES)},
    "credit_roles_attribution": {
        "CONCEPTUALIZER": "ORIGINATOR",
        "EXPLORER": "EXPLORER",
        "OPTIMIZER": "IMPLEMENTER",
        "FALSIFIER": "FALSIFIER",
        "REPRODUCER": "REPRODUCER",
        "REVIEWER": "REVIEWER",
        "STEWARD": "STEWARD",
    },
    "credit_roles_bulletin": {
        "originator": "ORIGINATOR",
        "implementer": "IMPLEMENTER",
        "tester": "TESTER",
        "refuter": "FALSIFIER",
        "helper": "HELPER",
    },
    "people_counters": {
        "leads": "LEAD",
        "builds": "LEAD with DERIVED_FROM, author not ADVERSARIAL_FALSIFIER",
        "challenges": "LEAD by ADVERSARIAL_FALSIFIER (FALSIFIER)",
        "built_on_by_others": "cited by: incoming DERIVED_FROM from another contributor",
        "tested": "cited by: incoming TESTS",
        "sources": "SOURCE (SOURCER)",
        "cleared_floor": "EXPERIMENT with SUPPORTS (IMPLEMENTER)",
        "valid_not_faster": "EXPERIMENT with REFUTES (FALSIFIER)",
        "threads": "DISCUSSION (DISCUSSION_THREAD)",
        "replies": "DISCUSSION (DISCUSSION_REPLY)",
        "volunteering": "HELPER",
        "credited": "DISCUSSION_OUTCOME credit entries",
    },
}
VISIBILITIES = frozenset({"ISLAND", "CAMPAIGN", "PUBLIC"})
EDGE_TYPES = frozenset(
    {
        "DERIVED_FROM",
        "TESTS",
        "SUPPORTS",
        "REFUTES",
        "REPRODUCES",
        "COMBINES",
        "INFORMED_BY",
    }
)
EDGE_TYPES_V2 = EDGE_TYPES | {"DISCUSSES"}
# Evidence kind "SOURCE" is a retained artifact digest; it is unrelated to the
# v2 SOURCE record type, which is a citable graph node (internal #348).
EVIDENCE_KINDS = frozenset({"ATTEMPT_RECORD", "ARTIFACT", "SOURCE"})
INTERVENTION_ACTIONS = frozenset({"ADMIT", "REJECT", "REDACT", "AMEND"})
REPRODUCTION_RESULTS = frozenset({"REPRODUCED", "NOT_REPRODUCED", "INCONCLUSIVE"})
# Hosted evaluator attempts run as hosted-agent-<sha256(submission_id)[:24]>
# (evaluator_candidate_runner). That id is per submission, not per person, and
# a hosted re-run is requested by a self-selected participant account, so a
# hosted reproduction is a participant-requested re-measurement: its result is
# still judged by the reproduction relation, but it never establishes the
# owner-assigned independence FINALIST_HANDOFF requires (internal #272).
# The whole prefix is reserved: lab, CLI and coordinator entry points refuse it
# (core.run_candidate, coordination plan validation), and only the hosted
# runner may use it, via core's hosted-identity capability.
HOSTED_AGENT_PREFIX = "hosted-agent-"
HOSTED_AGENT_RE = re.compile(r"^hosted-agent-[0-9a-f]{24}$")


def reserved_hosted_agent_id(actor: Any) -> bool:
    """True for any id in the reserved hosted-agent namespace."""
    return isinstance(actor, str) and actor.startswith(HOSTED_AGENT_PREFIX)


def participant_requested_reproduction(result: dict[str, Any]) -> bool:
    """True when the evaluator-retained reproduction attempt ran as a hosted agent.

    The record author must already equal this executor (checked earlier), so
    the retained attempt is the single source. Only the canonical hosted shape
    matches; the namespace itself is reserved at every non-hosted entry point.
    """
    agent = result.get("agent_id")
    return isinstance(agent, str) and HOSTED_AGENT_RE.fullmatch(agent) is not None
HANDOFF_DECISIONS = frozenset({"HANDOFF", "NO_FINALIST"})
ATTEMPT_STATUSES = frozenset(
    {"RESEARCH_CANDIDATE", "VALID_NOT_FASTER", "REJECTED", "INFRASTRUCTURE_FAILED"}
)


def reproduction_measurements_match(
    campaign: dict[str, Any], subject: dict[str, Any], reproduced: dict[str, Any]
) -> bool:
    """Apply the evaluator-owned v1 performance reproduction relation."""
    left = subject.get("measurement")
    right = reproduced.get("measurement")
    if not isinstance(left, dict) or not isinstance(right, dict):
        return False
    if left.get("metric") != right.get("metric") or left.get("unit") != right.get("unit"):
        return False
    if left.get("stable") is not True or right.get("stable") is not True:
        return False
    left_speedup = left.get("speedup")
    right_speedup = right.get("speedup")
    if not all(
        isinstance(value, (int, float)) and math.isfinite(value) and value > 0
        for value in (left_speedup, right_speedup)
    ):
        return False
    tolerance = 2 * campaign["measurement"]["max_relative_mad"]
    relative_delta = abs(right_speedup - left_speedup) / left_speedup
    return relative_delta <= tolerance

RECORD_KEYS = {
    "schema_version",
    "record_id",
    "campaign_id",
    "campaign_digest",
    "sequence",
    "created_at",
    "admitted_at",
    "record_type",
    "title",
    "summary",
    "author",
    "visibility",
    "island_id",
    "parents",
    "evidence_refs",
    "payload",
}
RECORD_KEYS_V2 = RECORD_KEYS | {"biomes"}


class ResearchGraphError(ValueError):
    pass


def canonical_json_bytes(value: Any) -> bytes:
    return (
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n"
    ).encode("ascii")


def _domain_digest(domain: str, value: Any) -> str:
    digest = hashlib.sha256()
    digest.update(domain.encode("ascii"))
    digest.update(b"\0")
    digest.update(canonical_json_bytes(value))
    return digest.hexdigest()


def campaign_digest(campaign: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_json_bytes(campaign)).hexdigest()


def record_schema_version(record: dict[str, Any]) -> int:
    version = record.get("schema_version")
    if type(version) is not int or version not in RECORD_ID_DOMAINS:
        raise ResearchGraphError("unsupported research record schema")
    return version


def record_actor_id(record: dict[str, Any]) -> str:
    """The person a record is attributed to: v1 actor_id, v2 contributor."""
    author = record["author"]
    return author["contributor"] if record["schema_version"] == 2 else author["actor_id"]


def record_executor(record: dict[str, Any]) -> tuple[Any, Any]:
    """The (executor, model) that ran a record's work, as retained attempts name them.

    v2 names the executor by the server-set ``provenance.instance_id``: an
    ``agt_`` grant instance, a ``hosted-agent-`` submission executor, or a lab
    agent id. The self-reported agent label never binds an attempt.
    """
    author = record["author"]
    if record["schema_version"] != 2:
        return author["actor_id"], author["model"]
    provenance = author["provenance"]
    model = provenance["model"]
    return provenance["instance_id"], None if model is None else model["value"]


def reproduction_is_independent(
    record: dict[str, Any], target: dict[str, Any]
) -> bool:
    """True when a v2 REPRODUCTION was run by a different person (internal #345).

    Independence is worked out, never stored: a v2 re-run by the experiment's
    own contributor is a re-measurement. It stays in the graph and the feed but
    earns no reproduction credit and never satisfies FINALIST_HANDOFF. A v1
    target names no contributor, so the person behind it is unknown offline and
    the re-run fails closed as a re-measurement. v1 records keep v1 rules.
    """
    if record["schema_version"] != 2 or target["schema_version"] != 2:
        return False
    return record["author"]["contributor"] != target["author"]["contributor"]


def reproduction_counts(record: dict[str, Any], target: dict[str, Any]) -> bool:
    """True when a REPRODUCTION can stand as independent evidence for target.

    A v1 reproduction is independent by construction (its validator refuses a
    same-actor one); a v2 one is independent only across contributors. Work
    selection uses the same test as FINALIST_HANDOFF, so an author's own re-run
    (internal #363) never retires the need for an independent reproduction.
    """
    return record["schema_version"] == 1 or reproduction_is_independent(record, target)


class BiomeCapError(ResearchGraphError):
    """A combination's inherited tags exceed MAX_RECORD_BIOMES (internal #350)."""


def record_biomes(record: dict[str, Any]) -> list[str]:
    """A record's biome tags; a v1 record has none."""
    return list(record.get("biomes", [])) if record.get("schema_version") == 2 else []


def combination_default_biomes(
    parents: Sequence[dict[str, Any]], records_by_id: dict[str, dict[str, Any]]
) -> list[str]:
    """Default tags of a combination lead (internal #350): the sorted union of the
    biomes of every record it ``COMBINES``. A lead with no ``COMBINES`` edge
    gets none. A union over ``MAX_RECORD_BIOMES`` is refused rather than cut,
    because choosing which tags to drop is the contributor's call: they name
    at most eight with ``--placement-biome``. The Worker applies the same rule
    at intake and at ``admit-lead``.
    """
    union: set[str] = set()
    for edge in parents:
        if edge.get("edge_type") == "COMBINES":
            target = records_by_id.get(edge.get("record_id"))
            if target is None:
                raise ResearchGraphError("research graph contains a dangling edge")
            union.update(record_biomes(target))
    if len(union) > MAX_RECORD_BIOMES:
        raise BiomeCapError(
            f"combined biomes exceed {MAX_RECORD_BIOMES}; name at most {MAX_RECORD_BIOMES} tags"
        )
    return sorted(union)


def research_record_id(record: dict[str, Any]) -> str:
    # The rgr1_ prefix is the ID format; the domain tag carries the version,
    # so relabelling a record's schema_version always changes its identity.
    domain = RECORD_ID_DOMAINS[record_schema_version(record)]
    material = dict(record)
    material.pop("record_id", None)
    return "rgr1_" + _domain_digest(domain, material)


def research_graph_digest(records: Sequence[dict[str, Any]]) -> str:
    material = {
        "schema_version": GRAPH_SCHEMA_VERSION,
        "record_ids": [record["record_id"] for record in records],
    }
    return _domain_digest("provably.fast/research-graph/v1", material)


def research_graph_contract() -> dict[str, Any]:
    return {
        "schema_version": GRAPH_SCHEMA_VERSION,
        "truth_label": GRAPH_TRUTH_LABEL,
        "record_id_domain": "provably.fast/research-record/v1",
        "graph_digest_domain": "provably.fast/research-graph/v1",
        "record_keys": sorted(RECORD_KEYS),
        "record_types": sorted(RECORD_TYPES),
        "roles": sorted(ROLES),
        "visibilities": sorted(VISIBILITIES),
        "edge_types": sorted(EDGE_TYPES),
        "evidence_kinds": sorted(EVIDENCE_KINDS),
        "terminal_record_type": "FINALIST_HANDOFF",
        "terminal_decisions": sorted(HANDOFF_DECISIONS),
        "reproduction_results": sorted(REPRODUCTION_RESULTS),
        "attempt_statuses": sorted(ATTEMPT_STATUSES),
        # v2 is the epic's only encoding change (internal #344): every v2 field is here;
        # later issues add behaviour, never fields. No production writer yet.
        "v2": {
            "schema_version": RECORD_SCHEMA_VERSION_V2,
            "status": "PROPOSED",
            "record_id_domain": RECORD_ID_DOMAINS[2],
            "record_types": sorted(RECORD_TYPES_V2),
            "roles": sorted(ROLES),
            "edge_types": sorted(EDGE_TYPES_V2),
            "record_keys": sorted(RECORD_KEYS_V2),
            "author_keys": ["contributor", "provenance", "role"],
            "provenance_keys": ["agent", "harness", "instance_id", "model"],
            "provenance_assurances": sorted(PROVENANCE_ASSURANCES),
            "edge_keys": ["edge_type", "note", "record_id"],
            "max_record_biomes": MAX_RECORD_BIOMES,
            "max_external_claims": MAX_EXTERNAL_CLAIMS,
            "digest_basis_by_scheme": dict(DIGEST_BASIS_BY_SCHEME),
            "discussion_text": {kind: list(text) for kind, text in DISCUSSION_TEXT.items()},
            "max_edge_note_chars": MAX_EDGE_NOTE_CHARS,
            "max_submitter_note_chars": MAX_SUBMITTER_NOTE_CHARS,
            "source_schemes": sorted(SOURCE_SCHEMES),
            "contribution_types": sorted(CONTRIBUTION_TYPES),
            "credit_roles": sorted(CREDIT_ROLES),
            # A copy: the validator reads these tables, and a caller editing
            # the contract it was handed must not change validation.
            "vocabulary": copy.deepcopy(VOCABULARY_V2),
        },
    }


def _require_keys(value: Any, required: set[str], context: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ResearchGraphError(f"{context} must be an object")
    missing = required - value.keys()
    unknown = value.keys() - required
    if missing or unknown:
        raise ResearchGraphError(
            f"{context} keys mismatch; missing={sorted(missing)}, unknown={sorted(unknown)}"
        )
    return value


def _bounded_text(value: Any, context: str, maximum: int, *, allow_empty: bool = False) -> str:
    if not isinstance(value, str):
        raise ResearchGraphError(f"{context} must be text")
    if (not allow_empty and not value.strip()) or len(value) > maximum:
        raise ResearchGraphError(f"{context} must contain at most {maximum} characters")
    if any(ord(character) < 32 and character not in "\n\t" for character in value):
        raise ResearchGraphError(f"{context} contains control characters")
    return value


def _one_of(value: Any, allowed: Any) -> bool:
    # Untrusted JSON may put an array or object where a closed-vocabulary term
    # belongs; an unhashable value must be a rejection, never a TypeError.
    return isinstance(value, str) and value in allowed


def _safe_id(value: Any, context: str) -> str:
    if not isinstance(value, str) or SAFE_ID_RE.fullmatch(value) is None:
        raise ResearchGraphError(f"invalid {context}")
    return value


def _sha256(value: Any, context: str) -> str:
    if not isinstance(value, str) or SHA256_RE.fullmatch(value) is None:
        raise ResearchGraphError(f"invalid {context}")
    return value


def _timestamp(value: Any, context: str) -> dt.datetime:
    if not isinstance(value, str) or RFC3339_UTC_RE.fullmatch(value) is None:
        raise ResearchGraphError(f"{context} must be a UTC RFC3339 timestamp")
    try:
        parsed = dt.datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise ResearchGraphError(f"invalid {context}") from exc
    if parsed.tzinfo != dt.timezone.utc:
        raise ResearchGraphError(f"{context} must be UTC")
    return parsed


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
            if depth > MAX_GRAPH_NESTING:
                raise ResearchGraphError(f"{context} exceeds its nesting limit")
            marker = id(item)
            if marker in active_containers:
                raise ResearchGraphError(f"{context} contains a reference cycle")
            active_containers.add(marker)
            stack.append((item, depth, True))
            if isinstance(item, dict):
                if not all(isinstance(key, str) for key in item):
                    raise ResearchGraphError(f"{context} contains a non-text object key")
                children = item.values()
            else:
                children = item
            stack.extend((child, depth + 1, False) for child in children)
        elif item is None or isinstance(item, (str, bool, int)):
            continue
        elif isinstance(item, float) and math.isfinite(item):
            continue
        else:
            raise ResearchGraphError(f"{context} contains a non-JSON value")


def load_research_record_input(path: Path) -> dict[str, Any]:
    """Return one regular, bounded, unambiguous JSON object safe for graph validation."""
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise ResearchGraphError(f"cannot open research graph record {path}: {exc}") from exc
    try:
        with os.fdopen(descriptor, "rb", closefd=True) as handle:
            metadata = os.fstat(handle.fileno())
            if not stat.S_ISREG(metadata.st_mode):
                raise ResearchGraphError("research graph record input is not a regular file")
            if metadata.st_size > MAX_GRAPH_LINE_BYTES:
                raise ResearchGraphError("research graph record input exceeds its byte limit")
            raw = handle.read(MAX_GRAPH_LINE_BYTES + 1)
    except OSError as exc:
        raise ResearchGraphError(f"cannot read research graph record {path}: {exc}") from exc
    if len(raw) > MAX_GRAPH_LINE_BYTES:
        raise ResearchGraphError("research graph record input exceeds its byte limit")
    def reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        value: dict[str, Any] = {}
        for key, item in pairs:
            if key in value:
                raise ResearchGraphError(
                    f"research graph record input contains duplicate object key {key!r}"
                )
            value[key] = item
        return value

    try:
        record = json.loads(
            raw.decode("utf-8"), object_pairs_hook=reject_duplicate_keys
        )
    except ResearchGraphError:
        raise
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise ResearchGraphError(f"invalid research graph record input: {exc}") from exc
    if not isinstance(record, dict):
        raise ResearchGraphError("research graph record must be an object")
    _validate_bounded_json_data(record, "research graph record input")
    if len(canonical_json_bytes(record)) > MAX_GRAPH_LINE_BYTES:
        raise ResearchGraphError("research graph record input exceeds its byte limit")
    return record


def _string_list(value: Any, context: str, maximum_items: int, maximum_length: int) -> list[str]:
    if not isinstance(value, list) or len(value) > maximum_items:
        raise ResearchGraphError(f"{context} must contain at most {maximum_items} items")
    return [
        _bounded_text(item, f"{context}[{index}]", maximum_length)
        for index, item in enumerate(value)
    ]


def contains_host_local_path(value: Any) -> bool:
    if isinstance(value, str):
        return any(pattern.search(value) is not None for pattern in LOCAL_PATH_PATTERNS)
    if isinstance(value, list):
        return any(contains_host_local_path(item) for item in value)
    if isinstance(value, dict):
        return any(contains_host_local_path(item) for item in value.values())
    return False


def redact_host_local_paths(value: Any) -> Any:
    if isinstance(value, str):
        for pattern in LOCAL_PATH_PATTERNS:
            if pattern.fullmatch(value) is not None:
                basename = value.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
                return basename or REDACTED_LOCAL_PATH
        for pattern in LOCAL_PATH_PATTERNS:
            value = pattern.sub(REDACTED_LOCAL_PATH, value)
        return value
    if isinstance(value, list):
        return [redact_host_local_paths(item) for item in value]
    if isinstance(value, dict):
        return {key: redact_host_local_paths(item) for key, item in value.items()}
    return value


def _validate_provenance(value: Any) -> dict[str, Any]:
    # instance_id is set only by the server (a grant instance, hosted executor
    # or lab agent id), so it carries no assurance label. agent, model and
    # harness are labelled with where their value came from (internal #345, internal #146).
    provenance = _require_keys(
        value, {"instance_id", "agent", "model", "harness"}, "author provenance"
    )
    if provenance["instance_id"] is not None:
        _safe_id(provenance["instance_id"], "provenance instance_id")
    for key, pattern in (("agent", MODEL_RE), ("model", MODEL_RE), ("harness", MODEL_RE)):
        field = provenance[key]
        if field is None:
            continue
        field = _require_keys(field, {"value", "assurance"}, f"provenance {key}")
        if not isinstance(field["value"], str) or pattern.fullmatch(field["value"]) is None:
            raise ResearchGraphError(f"invalid provenance {key} value")
        if not _one_of(field["assurance"], PROVENANCE_ASSURANCES):
            raise ResearchGraphError(f"invalid provenance {key} assurance")
    return provenance


def _validate_author(value: Any, record_type: str, version: int = 1) -> dict[str, Any]:
    if version == 2:
        # v2 names one contributor (github-<subject>); agent, model and harness
        # are provenance, never the contributor (internal #345).
        author = _require_keys(value, {"contributor", "role", "provenance"}, "author")
        if (
            not isinstance(author["contributor"], str)
            or CONTRIBUTOR_RE.fullmatch(author["contributor"]) is None
        ):
            raise ResearchGraphError("invalid author contributor")
        model = _validate_provenance(author["provenance"])["model"]
    else:
        author = _require_keys(value, {"actor_id", "role", "model"}, "author")
        _safe_id(author["actor_id"], "author actor_id")
        model = author["model"]
        if model is not None and (
            not isinstance(model, str) or MODEL_RE.fullmatch(model) is None
        ):
            raise ResearchGraphError(
                "agent model must be null or bounded self-reported text"
            )
    if not _one_of(author["role"], ROLES):
        raise ResearchGraphError("invalid author role")
    if author["role"] == "HUMAN" and model is not None:
        raise ResearchGraphError("human authors must not carry a model")
    if record_type in {"HUMAN_SEED", "HUMAN_INTERVENTION"} and author["role"] != "HUMAN":
        raise ResearchGraphError(f"{record_type} must be authored by a human")
    if record_type == "REPRODUCTION" and author["role"] != "REPRODUCER":
        raise ResearchGraphError("REPRODUCTION must be authored by a reproducer")
    if record_type == "FINALIST_HANDOFF" and author["role"] not in {"HUMAN", "SYNTHESIZER"}:
        raise ResearchGraphError("FINALIST_HANDOFF must be authored by a human or synthesizer")
    return author


# Invariant: a v1 edge is exactly {edge_type, record_id} over EDGE_TYPES; a v2
# edge is exactly {edge_type, record_id, note} over EDGE_TYPES_V2, with note
# null or bounded text. Neither version may carry the other's shape.
def _validate_parents(value: Any, version: int) -> list[dict[str, str]]:
    if not isinstance(value, list) or len(value) > 32:
        raise ResearchGraphError("parents must contain at most 32 edges")
    parents: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    edge_keys = {"edge_type", "record_id"} | ({"note"} if version == 2 else set())
    edge_types = EDGE_TYPES_V2 if version == 2 else EDGE_TYPES
    for index, raw in enumerate(value):
        edge = _require_keys(raw, edge_keys, f"parents[{index}]")
        if not _one_of(edge["edge_type"], edge_types):
            raise ResearchGraphError("invalid parent edge type")
        if version == 2 and edge["note"] is not None:
            # Self-reported usage note; never evidence (RESEARCH_GRAPH_V2.md).
            _bounded_text(edge["note"], "parent edge note", MAX_EDGE_NOTE_CHARS)
        if not isinstance(edge["record_id"], str) or RECORD_ID_RE.fullmatch(edge["record_id"]) is None:
            raise ResearchGraphError("invalid parent record_id")
        key = (edge["edge_type"], edge["record_id"])
        if key in seen:
            raise ResearchGraphError("duplicate parent edge")
        seen.add(key)
        parents.append(edge)
    return parents


def _validate_evidence_refs(value: Any) -> list[dict[str, str]]:
    if not isinstance(value, list) or len(value) > 32:
        raise ResearchGraphError("evidence_refs must contain at most 32 entries")
    refs: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for index, raw in enumerate(value):
        ref = _require_keys(raw, {"kind", "digest", "label"}, f"evidence_refs[{index}]")
        if not _one_of(ref["kind"], EVIDENCE_KINDS):
            raise ResearchGraphError("invalid evidence kind")
        _sha256(ref["digest"], "evidence digest")
        _bounded_text(ref["label"], "evidence label", 120)
        key = (ref["kind"], ref["digest"])
        if key in seen:
            raise ResearchGraphError("duplicate evidence reference")
        seen.add(key)
        refs.append(ref)
    return refs


def _validate_seed_payload(value: Any) -> dict[str, Any]:
    payload = _require_keys(
        value,
        {
            "hypothesis",
            "target_commit",
            "target_module",
            "mechanism",
            "invariants",
            "proposed_falsification",
            "references",
            "attribution",
        },
        "HUMAN_SEED payload",
    )
    _bounded_text(payload["hypothesis"], "seed hypothesis", 1200)
    if (
        not isinstance(payload["target_commit"], str)
        or GIT_COMMIT_RE.fullmatch(payload["target_commit"]) is None
    ):
        raise ResearchGraphError("invalid seed target_commit")
    _bounded_text(payload["target_module"], "seed target_module", 240)
    _bounded_text(payload["mechanism"], "seed mechanism", 1200)
    _string_list(payload["invariants"], "seed invariants", 32, 400)
    _bounded_text(payload["proposed_falsification"], "seed proposed_falsification", 1200)
    references = _string_list(payload["references"], "seed references", 32, 500)
    if any(not item.startswith(("https://", "http://", "urn:")) for item in references):
        raise ResearchGraphError("seed references must be HTTP(S) URLs or URNs")
    _bounded_text(payload["attribution"], "seed attribution", 240)
    return payload


def _validate_intervention_payload(value: Any) -> dict[str, Any]:
    payload = _require_keys(value, {"action", "reason", "redaction_note"}, "HUMAN_INTERVENTION payload")
    if not _one_of(payload["action"], INTERVENTION_ACTIONS):
        raise ResearchGraphError("invalid intervention action")
    _bounded_text(payload["reason"], "intervention reason", 800)
    if payload["redaction_note"] is not None:
        _bounded_text(payload["redaction_note"], "intervention redaction_note", 400)
    if payload["action"] == "REDACT" and payload["redaction_note"] is None:
        raise ResearchGraphError("REDACT intervention requires a redaction_note")
    return payload


def _validate_lead_payload(value: Any, version: int = 1) -> dict[str, Any]:
    keys = {"hypothesis", "mechanism", "expected_effect", "test_plan", "publication_reason"}
    if version == 2:
        keys |= {"original", "external_claims"}
    payload = _require_keys(value, keys, "LEAD payload")
    if version == 2:
        # Shape only; the citation rules need the graph (_validate_edge_rules).
        if type(payload["original"]) is not bool:
            raise ResearchGraphError("lead original must be a boolean")
        claims = payload["external_claims"]
        if not isinstance(claims, list) or len(claims) > MAX_EXTERNAL_CLAIMS:
            raise ResearchGraphError(
                f"lead external_claims must contain at most {MAX_EXTERNAL_CLAIMS} items"
            )
        for index, raw in enumerate(claims):
            claim = _require_keys(raw, {"text", "source_record_id"}, f"external_claims[{index}]")
            _bounded_text(claim["text"], "external claim text", MAX_EXTERNAL_CLAIM_CHARS)
            if (
                not isinstance(claim["source_record_id"], str)
                or RECORD_ID_RE.fullmatch(claim["source_record_id"]) is None
            ):
                raise ResearchGraphError("invalid external claim source_record_id")
    for key, maximum in (
        ("hypothesis", 1200),
        ("mechanism", 1200),
        ("expected_effect", 800),
        ("test_plan", 1200),
    ):
        _bounded_text(payload[key], f"lead {key}", maximum)
    if payload["publication_reason"] is not None:
        _bounded_text(payload["publication_reason"], "lead publication_reason", 500)
    return payload


def _validate_attempt_payload(value: Any, context: str, version: int = 1) -> dict[str, Any]:
    keys = {"attempt_id", "attempt_record_digest", "finding"}
    if version == 2:
        keys |= {"submitter_note"}
    payload = _require_keys(value, keys, f"{context} payload")
    _safe_id(payload["attempt_id"], f"{context} attempt_id")
    _sha256(payload["attempt_record_digest"], f"{context} attempt_record_digest")
    _bounded_text(payload["finding"], f"{context} finding", 1200)
    if version == 2 and payload["submitter_note"] is not None:
        # Self-reported approach, kept apart from the evaluator's finding.
        _bounded_text(
            payload["submitter_note"], f"{context} submitter_note", MAX_SUBMITTER_NOTE_CHARS
        )
    return payload


def _validate_reproduction_payload(value: Any) -> dict[str, Any]:
    payload = _require_keys(
        value,
        {"subject_record_id", "attempt_id", "attempt_record_digest", "result", "method", "finding"},
        "REPRODUCTION payload",
    )
    if not isinstance(payload["subject_record_id"], str) or RECORD_ID_RE.fullmatch(payload["subject_record_id"]) is None:
        raise ResearchGraphError("invalid reproduction subject_record_id")
    _safe_id(payload["attempt_id"], "reproduction attempt_id")
    _sha256(payload["attempt_record_digest"], "reproduction attempt_record_digest")
    if not _one_of(payload["result"], REPRODUCTION_RESULTS):
        raise ResearchGraphError("invalid reproduction result")
    _bounded_text(payload["method"], "reproduction method", 1200)
    _bounded_text(payload["finding"], "reproduction finding", 1200)
    return payload


def _validate_handoff_payload(value: Any) -> dict[str, Any]:
    payload = _require_keys(value, {"decision", "subject_record_id", "rationale"}, "FINALIST_HANDOFF payload")
    if not _one_of(payload["decision"], HANDOFF_DECISIONS):
        raise ResearchGraphError("invalid finalist handoff decision")
    if payload["subject_record_id"] is not None and (
        not isinstance(payload["subject_record_id"], str)
        or RECORD_ID_RE.fullmatch(payload["subject_record_id"]) is None
    ):
        raise ResearchGraphError("invalid handoff subject_record_id")
    if payload["decision"] == "HANDOFF" and payload["subject_record_id"] is None:
        raise ResearchGraphError("HANDOFF requires a subject_record_id")
    if payload["decision"] == "NO_FINALIST" and payload["subject_record_id"] is not None:
        raise ResearchGraphError("NO_FINALIST must not identify a finalist")
    _bounded_text(payload["rationale"], "handoff rationale", 1200)
    return payload


def _validate_memory_payload(value: Any) -> dict[str, Any]:
    payload = _require_keys(
        value,
        {
            "origin_campaign_id",
            "origin_campaign_digest",
            "mechanism",
            "applicability",
            "observed_result",
            "failure_mode",
            "invalidation_conditions",
            "evidence_digests",
            "expires_at",
        },
        "MEMORY_CAPSULE payload",
    )
    _safe_id(payload["origin_campaign_id"], "memory origin_campaign_id")
    _sha256(payload["origin_campaign_digest"], "memory origin_campaign_digest")
    for key in ("mechanism", "applicability", "observed_result"):
        _bounded_text(payload[key], f"memory {key}", 1200)
    if payload["failure_mode"] is not None:
        _bounded_text(payload["failure_mode"], "memory failure_mode", 800)
    _string_list(payload["invalidation_conditions"], "memory invalidation_conditions", 32, 500)
    if not isinstance(payload["evidence_digests"], list) or not payload["evidence_digests"]:
        raise ResearchGraphError("memory evidence_digests must not be empty")
    for digest in payload["evidence_digests"]:
        _sha256(digest, "memory evidence digest")
    if len(set(payload["evidence_digests"])) != len(payload["evidence_digests"]):
        raise ResearchGraphError("memory evidence_digests must be unique")
    if payload["expires_at"] is not None:
        _timestamp(payload["expires_at"], "memory expires_at")
    return payload


def _validate_source_payload(value: Any) -> dict[str, Any]:
    # The admitter fetches and derives snapshot_digest (source_snapshot.py);
    # only a commit digest can be checked offline.
    payload = _require_keys(
        value,
        {"id", "title", "authors", "snapshot_digest", "digest_basis", "relevance"},
        "SOURCE payload",
    )
    source_id = _require_keys(payload["id"], {"scheme", "value"}, "SOURCE id")
    if not _one_of(source_id["scheme"], SOURCE_SCHEMES):
        raise ResearchGraphError("invalid source scheme")
    if (
        not isinstance(source_id["value"], str)
        or SOURCE_VALUE_RES[source_id["scheme"]].fullmatch(source_id["value"]) is None
    ):
        raise ResearchGraphError("invalid source identifier")
    _bounded_text(payload["title"], "source title", 400)
    _string_list(payload["authors"], "source authors", 64, 200)
    _sha256(payload["snapshot_digest"], "source snapshot_digest")
    if not _one_of(payload["digest_basis"], DIGEST_BASES):
        raise ResearchGraphError("invalid source digest_basis")
    if payload["digest_basis"] != DIGEST_BASIS_BY_SCHEME[source_id["scheme"]]:
        raise ResearchGraphError("source digest_basis contradicts its scheme")
    if (source_id["scheme"] == "GIT_COMMIT"
            and payload["snapshot_digest"] != source_commit_digest(source_id["value"])):
        raise ResearchGraphError("commit source snapshot_digest is not the digest of its commit ID")
    _bounded_text(payload["relevance"], "source relevance", 800)
    return payload


def _validate_discussion_payload(value: Any, record_type: str) -> dict[str, Any]:
    # Only a digest of the body enters the graph; the body stays in D1, so
    # erasure never touches the graph (internal #349). No title or body text here.
    keys = {"thread_id", "body_digest"}
    if record_type == "DISCUSSION_REPLY":
        keys |= {"post_id"}
    if record_type == "DISCUSSION_OUTCOME":
        keys |= {"credit"}
    payload = _require_keys(value, keys, f"{record_type} payload")
    if not isinstance(payload["thread_id"], str) or THREAD_ID_RE.fullmatch(payload["thread_id"]) is None:
        raise ResearchGraphError(f"invalid {record_type} thread_id")
    if record_type == "DISCUSSION_REPLY" and (
        not isinstance(payload["post_id"], str) or POST_ID_RE.fullmatch(payload["post_id"]) is None
    ):
        raise ResearchGraphError("invalid DISCUSSION_REPLY post_id")
    _sha256(payload["body_digest"], f"{record_type} body_digest")
    if record_type == "DISCUSSION_OUTCOME":
        credit = payload["credit"]
        if not isinstance(credit, list) or len(credit) > 32:
            raise ResearchGraphError("outcome credit must contain at most 32 entries")
        seen: set[tuple[str, str]] = set()
        for index, raw in enumerate(credit):
            entry = _require_keys(raw, {"role", "contributor"}, f"outcome credit[{index}]")
            if not _one_of(entry["role"], CREDIT_ROLES):
                raise ResearchGraphError("invalid outcome credit role")
            if (
                not isinstance(entry["contributor"], str)
                or CONTRIBUTOR_RE.fullmatch(entry["contributor"]) is None
            ):
                raise ResearchGraphError("invalid outcome credit contributor")
            key = (entry["role"], entry["contributor"])
            if key in seen:
                raise ResearchGraphError("duplicate outcome credit entry")
            seen.add(key)
    return payload


PAYLOAD_VALIDATORS = {
    "HUMAN_SEED": _validate_seed_payload,
    "HUMAN_INTERVENTION": _validate_intervention_payload,
    "LEAD": _validate_lead_payload,
    "EXPERIMENT": lambda value: _validate_attempt_payload(value, "EXPERIMENT"),
    "REPRODUCTION": _validate_reproduction_payload,
    "FINALIST_HANDOFF": _validate_handoff_payload,
    "MEMORY_CAPSULE": _validate_memory_payload,
}
PAYLOAD_VALIDATORS_V2 = {
    **PAYLOAD_VALIDATORS,
    "LEAD": lambda value: _validate_lead_payload(value, 2),
    "EXPERIMENT": lambda value: _validate_attempt_payload(value, "EXPERIMENT", 2),
    "SOURCE": _validate_source_payload,
    **{
        record_type: (lambda value, kind=record_type: _validate_discussion_payload(value, kind))
        for record_type in DISCUSSION_TYPES
    },
}


def make_research_record(
    *,
    campaign: dict[str, Any],
    sequence: int,
    created_at: str,
    admitted_at: str | None = None,
    record_type: str,
    title: str,
    summary: str,
    author: dict[str, Any],
    visibility: str,
    island_id: str | None,
    parents: list[dict[str, str]],
    evidence_refs: list[dict[str, str]],
    payload: dict[str, Any],
    schema_version: int = GRAPH_SCHEMA_VERSION,
    biomes: list[str] | None = None,
) -> dict[str, Any]:
    record = {
        "schema_version": schema_version,
        "record_id": "",
        "campaign_id": campaign["campaign_id"],
        "campaign_digest": campaign_digest(campaign),
        "sequence": sequence,
        "created_at": created_at,
        "admitted_at": admitted_at if admitted_at is not None else created_at,
        "record_type": record_type,
        "title": title,
        "summary": summary,
        "author": author,
        "visibility": visibility,
        "island_id": island_id,
        "parents": parents,
        "evidence_refs": evidence_refs,
        "payload": payload,
    }
    if schema_version == 2:
        record["biomes"] = [] if biomes is None else biomes
    record["record_id"] = research_record_id(record)
    return record


def _validate_record_shape(
    record: Any, campaign: dict[str, Any], expected_sequence: int
) -> dict[str, Any]:
    if not isinstance(record, dict):
        raise ResearchGraphError(f"record[{expected_sequence}] must be an object")
    version = record_schema_version(record)
    record = _require_keys(
        record, RECORD_KEYS_V2 if version == 2 else RECORD_KEYS, f"record[{expected_sequence}]"
    )
    record_types = RECORD_TYPES_V2 if version == 2 else RECORD_TYPES
    payload_validators = PAYLOAD_VALIDATORS_V2 if version == 2 else PAYLOAD_VALIDATORS
    if record["campaign_id"] != campaign["campaign_id"]:
        raise ResearchGraphError("research record belongs to a different campaign")
    if record["campaign_digest"] != campaign_digest(campaign):
        raise ResearchGraphError("research record uses a stale campaign digest")
    if (
        type(record["sequence"]) is not int
        or record["sequence"] != expected_sequence
    ):
        raise ResearchGraphError("research record sequence is not contiguous")
    created_at = _timestamp(record["created_at"], "record created_at")
    admitted_at = _timestamp(record["admitted_at"], "record admitted_at")
    if created_at > admitted_at:
        raise ResearchGraphError("research record creation is after evaluator admission")
    if not _one_of(record["record_type"], record_types):
        raise ResearchGraphError("invalid research record type")
    _bounded_text(record["title"], "record title", 160)
    _bounded_text(record["summary"], "record summary", 1200)
    if version == 2 and record["record_type"] in DISCUSSION_TEXT and (
        (record["title"], record["summary"]) != DISCUSSION_TEXT[record["record_type"]]
    ):
        raise ResearchGraphError("discussion records carry no title or body text")
    _validate_author(record["author"], record["record_type"], version)
    if version == 2:
        # Navigation metadata, not evidence (internal #350). Whether each tag names an
        # ACTIVE biome needs the map ledger, so the admitter checks it
        # (remote_maintain.proposal_biomes); re-tags live in that ledger.
        biomes = record["biomes"]
        if not isinstance(biomes, list) or len(biomes) > MAX_RECORD_BIOMES:
            raise ResearchGraphError(f"biomes must contain at most {MAX_RECORD_BIOMES} items")
        if any(not isinstance(item, str) or BIOME_ID_RE.fullmatch(item) is None for item in biomes):
            raise ResearchGraphError("invalid biome id")
        if biomes != sorted(set(biomes)):
            raise ResearchGraphError("biomes must be sorted and unique")
    if not _one_of(record["visibility"], VISIBILITIES):
        raise ResearchGraphError("invalid record visibility")
    if record["visibility"] == "ISLAND":
        _safe_id(record["island_id"], "island_id")
    elif record["island_id"] is not None:
        raise ResearchGraphError("campaign/public records must not carry island_id")
    _validate_parents(record["parents"], version)
    _validate_evidence_refs(record["evidence_refs"])
    payload_validators[record["record_type"]](record["payload"])
    if record["visibility"] != "ISLAND" and contains_host_local_path(record):
        raise ResearchGraphError("campaign/public research record contains a host-local path")
    if record["record_id"] != research_record_id(record):
        raise ResearchGraphError("research record identity mismatch")
    return record


def _edges(record: dict[str, Any], edge_type: str) -> list[dict[str, str]]:
    return [edge for edge in record["parents"] if edge["edge_type"] == edge_type]


def _require_parent_types(
    record: dict[str, Any], records_by_id: dict[str, dict[str, Any]], edge_type: str,
    allowed_types: set[str], *, count: int | None = None,
) -> list[dict[str, str]]:
    edges = _edges(record, edge_type)
    if count is not None and len(edges) != count:
        raise ResearchGraphError(
            f"{record['record_type']} requires exactly {count} {edge_type} edge(s)"
        )
    for edge in edges:
        if records_by_id[edge["record_id"]]["record_type"] not in allowed_types:
            raise ResearchGraphError(f"{edge_type} points to an invalid record type")
    return edges


def _require_same_thread(
    record: dict[str, Any],
    records_by_id: dict[str, dict[str, Any]],
    discussed: list[dict[str, str]],
) -> None:
    # A reply or outcome names its thread twice: by edge and by thread_id.
    thread = records_by_id[discussed[0]["record_id"]]
    if thread["payload"]["thread_id"] != record["payload"]["thread_id"]:
        raise ResearchGraphError(f"{record['record_type']} discusses another thread")


def _require_new_discussion(
    record: dict[str, Any], records_by_id: dict[str, dict[str, Any]], key: tuple[str, ...]
) -> None:
    # One node per bulletin thread and per reply, and one outcome node per
    # retained outcome content (internal #349): a later admission cites the existing one.
    mine = tuple(record["payload"][name] for name in key)
    if any(prior["record_type"] == record["record_type"]
           and tuple(prior["payload"][name] for name in key) == mine
           for prior in records_by_id.values()):
        raise ResearchGraphError(f"{record['record_type']} is already in the graph")


def _reject_expired_memory(
    record: dict[str, Any],
    records_by_id: dict[str, dict[str, Any]],
    informed: list[dict[str, str]],
) -> None:
    # Expiry is judged at evaluator-owned admission, for every record type that
    # may cite a MEMORY_CAPSULE; other INFORMED_BY targets carry no expiry.
    consumed_at = _timestamp(record["admitted_at"], "record admitted_at")
    for edge in informed:
        memory = records_by_id[edge["record_id"]]
        if memory["record_type"] != "MEMORY_CAPSULE":
            continue
        expires_at = memory["payload"]["expires_at"]
        if expires_at is not None and consumed_at >= _timestamp(
            expires_at, "memory expires_at"
        ):
            raise ResearchGraphError(
                f"{record['record_type'].lower()} depends on expired memory"
            )


def _validate_edge_rules(
    record: dict[str, Any], records_by_id: dict[str, dict[str, Any]]
) -> None:
    record_type = record["record_type"]
    parent_types = {edge["edge_type"] for edge in record["parents"]}
    for edge in record["parents"]:
        parent = records_by_id.get(edge["record_id"])
        if parent is None:
            raise ResearchGraphError("research graph contains a dangling edge")
        if parent["sequence"] >= record["sequence"]:
            raise ResearchGraphError("research graph edge does not point backward")
        if (
            record["visibility"] == "ISLAND"
            and parent["visibility"] == "ISLAND"
            and record["island_id"] != parent["island_id"]
        ):
            raise ResearchGraphError("research graph edge crosses private islands")
        if (
            record["visibility"] != "ISLAND"
            and parent["visibility"] == "ISLAND"
            and (
                record_type != "LEAD"
                or record["payload"].get("publication_reason") is None
            )
        ):
            raise ResearchGraphError("private research leaves an island without publication reason")

    if record_type == "HUMAN_SEED":
        if record["parents"] or record["evidence_refs"]:
            raise ResearchGraphError("HUMAN_SEED must not claim parents or retained evidence")
    elif record_type == "HUMAN_INTERVENTION":
        if parent_types != {"DERIVED_FROM"}:
            raise ResearchGraphError("HUMAN_INTERVENTION must derive only from one seed")
        _require_parent_types(record, records_by_id, "DERIVED_FROM", {"HUMAN_SEED"}, count=1)
    elif record_type == "LEAD":
        if parent_types - {"DERIVED_FROM", "INFORMED_BY", "COMBINES"}:
            raise ResearchGraphError("LEAD contains an invalid edge type")
        informed = [
            edge
            for edge in _require_parent_types(
                record, records_by_id, "INFORMED_BY", {"MEMORY_CAPSULE", "SOURCE"}
            )
            if records_by_id[edge["record_id"]]["record_type"] == "MEMORY_CAPSULE"
        ]
        _reject_expired_memory(record, records_by_id, informed)
        _require_parent_types(
            record,
            records_by_id,
            "DERIVED_FROM",
            {"HUMAN_SEED", "HUMAN_INTERVENTION", "LEAD"},
        )
        combined = _require_parent_types(record, records_by_id, "COMBINES", {"LEAD", "EXPERIMENT"})
        if record["schema_version"] == 2:
            # Checked citations (internal #346): a v2 lead cites its parents or says it
            # has none; the v1 explorer exemption does not carry over.
            if record["payload"]["original"] == bool(record["parents"]):
                raise ResearchGraphError("v2 lead must cite parents or declare original, not both")
            if len(combined) == 1:
                raise ResearchGraphError("combination lead must combine at least two records")
            sources = {
                edge["record_id"]
                for edge in _edges(record, "INFORMED_BY")
                if records_by_id[edge["record_id"]]["record_type"] == "SOURCE"
            }
            if any(claim["source_record_id"] not in sources
                   for claim in record["payload"]["external_claims"]):
                raise ResearchGraphError("external claim must cite one of the lead's INFORMED_BY sources")
        elif record["author"]["role"] not in {"BLIND_EXPLORER", "OPEN_EXPLORER"} and not record["parents"]:
            raise ResearchGraphError("non-blind lead must declare its provenance")
        if informed and record["payload"]["publication_reason"] is None:
            raise ResearchGraphError("memory-informed lead must state its publication_reason")
    elif record_type == "EXPERIMENT":
        if parent_types - {"TESTS", "SUPPORTS", "REFUTES"}:
            raise ResearchGraphError("EXPERIMENT contains an invalid edge type")
        tested = _require_parent_types(record, records_by_id, "TESTS", {"LEAD"}, count=1)
        for edge_type in ("SUPPORTS", "REFUTES"):
            for edge in _require_parent_types(record, records_by_id, edge_type, {"LEAD"}):
                if edge["record_id"] != tested[0]["record_id"]:
                    raise ResearchGraphError("experiment claim edge targets a different lead")
        if _edges(record, "SUPPORTS") and _edges(record, "REFUTES"):
            raise ResearchGraphError("experiment cannot both support and refute one lead")
        # Evaluator-written records are never tagged by a person (internal #350): they
        # carry exactly the biomes of the lead they test. Re-tags are map
        # ledger placements, not record fields.
        if record["schema_version"] == 2 and record["biomes"] != record_biomes(
            records_by_id[tested[0]["record_id"]]
        ):
            raise ResearchGraphError("EXPERIMENT biomes must equal its tested lead's biomes")
    elif record_type == "REPRODUCTION":
        if parent_types != {"REPRODUCES"}:
            raise ResearchGraphError("REPRODUCTION must contain one REPRODUCES edge")
        edges = _require_parent_types(
            record, records_by_id, "REPRODUCES", {"EXPERIMENT"}, count=1
        )
        target = records_by_id[edges[0]["record_id"]]
        if record["payload"]["subject_record_id"] != target["record_id"]:
            raise ResearchGraphError("reproduction subject contradicts its edge")
        if record["schema_version"] == 2 and record["biomes"] != record_biomes(target):
            raise ResearchGraphError("REPRODUCTION biomes must equal its experiment's biomes")
        # v2 keeps a same-person re-run as a re-measurement (internal #345); only v1
        # refuses it outright.
        if record["schema_version"] == 1 and record_actor_id(record) == record_actor_id(target):
            raise ResearchGraphError("an experiment author cannot certify its reproduction")
    elif record_type == "FINALIST_HANDOFF":
        if parent_types - {"COMBINES"} or not record["parents"]:
            raise ResearchGraphError("FINALIST_HANDOFF must combine prior evidence")
        combined = _require_parent_types(
            record, records_by_id, "COMBINES", {"EXPERIMENT", "REPRODUCTION", "LEAD"}
        )
        if record["payload"]["decision"] == "HANDOFF":
            subject = record["payload"]["subject_record_id"]
            if not any(
                edge["record_id"] == subject
                and records_by_id[edge["record_id"]]["record_type"] == "EXPERIMENT"
                for edge in combined
            ):
                raise ResearchGraphError(
                    "HANDOFF subject must be a combined experiment"
                )
    elif record_type == "MEMORY_CAPSULE":
        if record["parents"]:
            raise ResearchGraphError("MEMORY_CAPSULE must cite evidence, not local parents")
        evidence = {ref["digest"] for ref in record["evidence_refs"]}
        if evidence != set(record["payload"]["evidence_digests"]):
            raise ResearchGraphError("memory capsule evidence contradicts its references")
    elif record_type == "SOURCE":
        if record["parents"]:
            raise ResearchGraphError("SOURCE must not claim parents")
        # One SOURCE per (scheme, value): a second admission of the same source
        # is refused, so a later lead cites the existing node (internal #348).
        key = source_key(record["payload"]["id"])
        if any(prior["record_type"] == "SOURCE" and source_key(prior["payload"]["id"]) == key
               for prior in records_by_id.values()):
            raise ResearchGraphError("source is already in the graph; cite the existing SOURCE")
    elif record_type == "DISCUSSION_THREAD":
        if parent_types - {"DISCUSSES"}:
            raise ResearchGraphError("DISCUSSION_THREAD contains an invalid edge type")
        if len(_edges(record, "DISCUSSES")) > 1:
            raise ResearchGraphError("DISCUSSION_THREAD discusses at most one record")
        _require_parent_types(record, records_by_id, "DISCUSSES", NON_DISCUSSION_TYPES_V2)
        _require_new_discussion(record, records_by_id, ("thread_id",))
    elif record_type == "DISCUSSION_OUTCOME":
        if parent_types != {"DISCUSSES"}:
            raise ResearchGraphError("DISCUSSION_OUTCOME must discuss only its thread")
        _require_same_thread(
            record,
            records_by_id,
            _require_parent_types(
                record, records_by_id, "DISCUSSES", {"DISCUSSION_THREAD"}, count=1
            ),
        )
        _require_new_discussion(record, records_by_id, ("thread_id", "body_digest"))
    elif record_type == "DISCUSSION_REPLY":
        if parent_types - {"DISCUSSES", "DERIVED_FROM", "INFORMED_BY"}:
            raise ResearchGraphError("DISCUSSION_REPLY contains an invalid edge type")
        _require_same_thread(
            record,
            records_by_id,
            _require_parent_types(
                record, records_by_id, "DISCUSSES", {"DISCUSSION_THREAD"}, count=1
            ),
        )
        _require_parent_types(
            record,
            records_by_id,
            "DERIVED_FROM",
            (NON_DISCUSSION_TYPES_V2 - {"SOURCE"}) | {"DISCUSSION_REPLY"},
        )
        _require_new_discussion(record, records_by_id, ("post_id",))
        _reject_expired_memory(
            record,
            records_by_id,
            _require_parent_types(
                record, records_by_id, "INFORMED_BY", {"MEMORY_CAPSULE", "SOURCE"}
            ),
        )

    if record["author"]["role"] == "BLIND_EXPLORER":
        pending = [edge["record_id"] for edge in record["parents"]]
        seen: set[str] = set()
        while pending:
            parent_id = pending.pop()
            if parent_id in seen:
                continue
            seen.add(parent_id)
            parent = records_by_id[parent_id]
            if parent["record_type"] in {"HUMAN_SEED", "HUMAN_INTERVENTION"}:
                raise ResearchGraphError(
                    "blind-authored record depends on human seed material"
                )
            pending.extend(edge["record_id"] for edge in parent["parents"])


def _attempt_evidence(record: dict[str, Any]) -> str:
    attempts = [
        ref["digest"] for ref in record["evidence_refs"] if ref["kind"] == "ATTEMPT_RECORD"
    ]
    if len(attempts) != 1:
        raise ResearchGraphError(f"{record['record_type']} requires one attempt evidence reference")
    return attempts[0]


def _validate_attempt_binding(
    record: dict[str, Any], results_by_id: dict[str, dict[str, Any]]
) -> dict[str, Any]:
    payload = record["payload"]
    result = results_by_id.get(payload["attempt_id"])
    if result is None:
        raise ResearchGraphError("research graph references an unknown attempt")
    if result.get("record_digest") != payload["attempt_record_digest"]:
        raise ResearchGraphError("research graph attempt digest contradicts retained result")
    if _attempt_evidence(record) != payload["attempt_record_digest"]:
        raise ResearchGraphError("research graph evidence digest contradicts its payload")
    if is_whole_proof(result):
        # A whole-proof result keeps the graph's campaign on the record and names the
        # contract it was measured under; only a published frontier's contract binds,
        # and only to an experiment (internal #343).
        if record["record_type"] != "EXPERIMENT":
            raise ResearchGraphError("a whole-proof result can bind only an experiment")
        from .whole_proof_graph import contract_digests

        if result.get("campaign_digest") not in contract_digests():
            raise ResearchGraphError("whole-proof attempt names no published frontier contract")
    elif result.get("campaign_id") != record["campaign_id"]:
        raise ResearchGraphError("research graph attempt belongs to another campaign")
    elif result.get("campaign_digest") != record["campaign_digest"]:
        raise ResearchGraphError("research graph attempt uses a stale campaign digest")
    executor_agent, executor_model = record_executor(record)
    if result.get("agent_id") != executor_agent:
        raise ResearchGraphError(
            "research graph author contradicts retained attempt executor"
        )
    if result.get("agent_model") != executor_model:
        raise ResearchGraphError(
            "research graph model contradicts retained attempt executor"
        )
    if _timestamp(record["created_at"], "record created_at") < _timestamp(
        result.get("created_at"), "attempt created_at"
    ):
        raise ResearchGraphError("research graph record predates its retained attempt")
    return result


def _validate_research_graph_at(
    records: Sequence[Any],
    campaign: dict[str, Any],
    results: Sequence[dict[str, Any]],
) -> list[dict[str, Any]]:
    if not isinstance(records, Sequence) or isinstance(records, (str, bytes)):
        raise ResearchGraphError("research graph must be a sequence")
    if len(records) > MAX_GRAPH_RECORDS:
        raise ResearchGraphError("research graph exceeds its record limit")
    validated: list[dict[str, Any]] = []
    records_by_id: dict[str, dict[str, Any]] = {}
    prior_timestamp: dt.datetime | None = None
    prior_admission: dt.datetime | None = None
    prior_version = 1
    terminal_seen = False
    for sequence, raw in enumerate(records):
        if terminal_seen:
            raise ResearchGraphError("records appear after FINALIST_HANDOFF")
        record = _validate_record_shape(raw, campaign, sequence)
        if record["record_type"] == "REPRODUCTION" and is_graph_only_campaign(campaign):
            raise ResearchGraphError("a graph-only campaign holds no reproductions")
        if record["record_type"] == "EXPERIMENT" and binds_no_results(campaign):
            raise ResearchGraphError("a graph that names no evaluator holds no experiments")
        if record["record_id"] in records_by_id:
            raise ResearchGraphError("duplicate research record identity")
        # v2 applies to new records only: once one is admitted, v1 appends
        # (and their weaker rules) are closed for this campaign graph.
        if record["schema_version"] < prior_version:
            raise ResearchGraphError("research record schema version decreases")
        prior_version = record["schema_version"]
        parsed_timestamp = _timestamp(record["created_at"], "record created_at")
        parsed_admission = _timestamp(record["admitted_at"], "record admitted_at")
        if prior_timestamp is not None and parsed_timestamp < prior_timestamp:
            raise ResearchGraphError("research record timestamps are not monotonic")
        if prior_admission is not None and parsed_admission < prior_admission:
            raise ResearchGraphError("research admission timestamps are not monotonic")
        _validate_edge_rules(record, records_by_id)
        records_by_id[record["record_id"]] = record
        validated.append(record)
        prior_timestamp = parsed_timestamp
        prior_admission = parsed_admission
        terminal_seen = record["record_type"] == "FINALIST_HANDOFF"

    if validated and validated[0]["record_type"] not in {
        "HUMAN_SEED", "MEMORY_CAPSULE", "LEAD", "SOURCE", "DISCUSSION_THREAD"
    }:
        raise ResearchGraphError("research graph starts without a seed, memory, or blind lead")
    handoffs = [record for record in validated if record["record_type"] == "FINALIST_HANDOFF"]
    if len(handoffs) > 1:
        raise ResearchGraphError("research graph contains multiple finalist handoffs")

    results_by_id = {result["attempt_id"]: result for result in results}
    if len(results_by_id) != len(results):
        raise ResearchGraphError("retained attempt identifiers are not unique")
    result_for_record: dict[str, dict[str, Any]] = {}
    bound_attempt_ids: set[str] = set()
    for record in validated:
        if record["record_type"] in {"EXPERIMENT", "REPRODUCTION"}:
            # Attempt-binding invariant: one evaluator result can support only
            # one admitted experiment or reproduction in a research graph.
            attempt_id = record["payload"]["attempt_id"]
            if attempt_id in bound_attempt_ids:
                raise ResearchGraphError("duplicate retained attempt binding")
            bound_attempt_ids.add(attempt_id)
            result_for_record[record["record_id"]] = _validate_attempt_binding(
                record, results_by_id
            )

    for record in validated:
        if record["record_type"] == "EXPERIMENT":
            result = result_for_record[record["record_id"]]
            status = result["status"]
            tested_edge = _edges(record, "TESTS")[0]
            tested_lead = records_by_id[tested_edge["record_id"]]
            # Chronology invariant: the evaluator result must be created only
            # after the tested lead has been admitted to the canonical graph.
            if _timestamp(
                result.get("created_at"), "experiment attempt created_at"
            ) <= _timestamp(tested_lead["admitted_at"], "tested lead admitted_at"):
                raise ResearchGraphError(
                    "experiment attempt does not postdate the tested lead admission"
                )
            if status in {"REJECTED", "INFRASTRUCTURE_FAILED"} and (
                _edges(record, "SUPPORTS") or _edges(record, "REFUTES")
            ):
                raise ResearchGraphError("failed experiment cannot support or refute a lead")
            whole_proof = is_whole_proof(result)
            if whole_proof and status not in {"MEASURED_IMPROVEMENT", "VALID_NOT_FASTER"}:
                raise ResearchGraphError("whole-proof experiment is not a measured verdict")
            if not whole_proof and _edges(record, "SUPPORTS") and status != "RESEARCH_CANDIDATE":
                raise ResearchGraphError("support edge contradicts evaluator outcome")
            if not whole_proof and _edges(record, "REFUTES") and status != "VALID_NOT_FASTER":
                raise ResearchGraphError("refutation edge contradicts evaluator outcome")
            if whole_proof:
                # The evaluator's verdict and text, exactly: one verdict edge, the fixed
                # summary and finding for that result, and no self-reported note (internal #343).
                # Faster, or beating the frontier under the rule of the day the record was
                # published, supports the lead; see whole_proof_graph.verdict.
                from .whole_proof_graph import experiment_text, verdict as whole_proof_verdict

                verdict = whole_proof_verdict(result, record["admitted_at"])
                if [edge["edge_type"] for edge in record["parents"]] != ["TESTS", verdict]:
                    raise ResearchGraphError("whole-proof experiment must carry exactly its verdict edge")
                if (record["summary"], record["payload"]["finding"]) != experiment_text(
                        result, record["admitted_at"]):
                    raise ResearchGraphError("whole-proof experiment text contradicts its result")
                if record["payload"].get("submitter_note") is not None:
                    raise ResearchGraphError("whole-proof experiment carries a submitter note")
        elif record["record_type"] == "REPRODUCTION":
            target_id = record["payload"]["subject_record_id"]
            target_result = result_for_record[target_id]
            if is_whole_proof(target_result):
                # Re-runs of whole-proof jobs have no relation yet: fail closed.
                raise ResearchGraphError("a whole-proof experiment cannot be reproduced here")
            reproduction_result = result_for_record[record["record_id"]]
            if _timestamp(
                reproduction_result.get("created_at"), "reproduction attempt created_at"
            ) <= _timestamp(target_result.get("created_at"), "subject attempt created_at"):
                raise ResearchGraphError(
                    "reproduction attempt does not postdate its subject attempt"
                )
            same_outcome = (
                target_result["status"] == reproduction_result["status"]
                and target_result["reason_code"] == reproduction_result["reason_code"]
            )
            same_candidate = (
                target_result.get("candidate_id")
                == reproduction_result.get("candidate_id")
                and target_result.get("patch_digest")
                == reproduction_result.get("patch_digest")
            )
            same_measurement = reproduction_measurements_match(
                campaign, target_result, reproduction_result
            )
            independent = (
                target_result.get("agent_id")
                != reproduction_result.get("agent_id")
            )
            declared = record["payload"]["result"]
            # A v2 re-measurement may still find REPRODUCED; independence is
            # derived from contributors, never refused (internal #345).
            if record["schema_version"] == 1 and declared == "REPRODUCED" and not independent:
                raise ResearchGraphError(
                    "reproduction executor is not independent in retained evidence"
                )
            if declared == "REPRODUCED" and not (
                same_outcome and same_candidate and same_measurement
            ):
                raise ResearchGraphError(
                    "reproduction claim contradicts retained candidate, outcome, or measurement"
                )
            if declared == "NOT_REPRODUCED" and (
                same_outcome and same_candidate and same_measurement
            ):
                raise ResearchGraphError("non-reproduction claim contradicts retained outcomes")

    if handoffs and handoffs[0]["payload"]["decision"] == "HANDOFF":
        combined_ids = {
            edge["record_id"]
            for edge in handoffs[0]["parents"]
            if edge["edge_type"] == "COMBINES"
        }
        subject = handoffs[0]["payload"]["subject_record_id"]
        reproductions = [
            record
            for record in validated
            if record["record_type"] == "REPRODUCTION"
            and record["record_id"] in combined_ids
            and record["payload"]["subject_record_id"] == subject
            and record["payload"]["result"] == "REPRODUCED"
            and not participant_requested_reproduction(result_for_record[record["record_id"]])
            and reproduction_counts(record, records_by_id[subject])
        ]
        if not reproductions:
            raise ResearchGraphError("finalist handoff lacks independent reproduction")
        if result_for_record[subject]["status"] != "RESEARCH_CANDIDATE":
            raise ResearchGraphError("finalist handoff subject is not a research candidate")
    return validated


def validate_research_graph(
    records: Sequence[Any], campaign: dict[str, Any], results: Sequence[dict[str, Any]]
) -> list[dict[str, Any]]:
    # Replay is a pure function of retained bytes. Wall-clock checks belong to
    # the evaluator-owned append boundary; applying them here would make a
    # valid persisted graph unreadable after an NTP or VM clock rollback.
    return _validate_research_graph_at(records, campaign, results)


def _read_graph_records(
    handle: Any, path: Path, *, require_canonical_eof: bool
) -> list[dict[str, Any]]:
    try:
        metadata = os.fstat(handle.fileno())
    except (AttributeError, io.UnsupportedOperation):
        handle.seek(0, os.SEEK_END)
        size = handle.tell()
    else:
        if not stat.S_ISREG(metadata.st_mode):
            raise ResearchGraphError(f"research graph is not a regular file: {path}")
        size = metadata.st_size
    if size > MAX_GRAPH_BYTES:
        raise ResearchGraphError("research graph exceeds its byte limit")
    handle.seek(0)
    records: list[dict[str, Any]] = []
    line_number = 0
    while True:
        raw = handle.readline(MAX_GRAPH_LINE_BYTES + 1)
        if not raw:
            break
        line_number += 1
        if len(raw) > MAX_GRAPH_LINE_BYTES:
            raise ResearchGraphError("research graph line exceeds its byte limit")
        if not raw.endswith(b"\n") and require_canonical_eof:
            raise ResearchGraphError("research graph has an unterminated final record")
        try:
            line = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ResearchGraphError(
                f"invalid UTF-8 research graph at {path}:{line_number}"
            ) from exc
        if not line.strip():
            raise ResearchGraphError(
                f"noncanonical blank research graph line at {path}:{line_number}"
            )
        if len(records) >= MAX_GRAPH_RECORDS:
            raise ResearchGraphError("research graph exceeds its record limit")
        try:
            record = json.loads(line)
        except (json.JSONDecodeError, RecursionError) as exc:
            raise ResearchGraphError(f"invalid research graph at {path}:{line_number}: {exc}") from exc
        try:
            canonical = canonical_json_bytes(record)
        except (RecursionError, ValueError) as exc:
            raise ResearchGraphError(
                f"invalid research graph at {path}:{line_number}: excessive nesting"
            ) from exc
        if raw != canonical:
            raise ResearchGraphError(
                f"noncanonical research graph record at {path}:{line_number}"
            )
        records.append(record)
    return records


def load_research_graph(
    path: Path,
    campaign: dict[str, Any],
    results: Sequence[dict[str, Any]],
    *,
    shared_store: bool = False,
) -> list[dict[str, Any]]:
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags)
    except FileNotFoundError as exc:
        raise ResearchGraphError(f"research graph does not exist: {path}") from exc
    except OSError as exc:
        raise ResearchGraphError(f"cannot open research graph {path}: {exc}") from exc
    try:
        with os.fdopen(descriptor, "rb", closefd=True) as handle:
            records = _read_graph_records(
                handle, path, require_canonical_eof=True
            )
    except OSError as exc:
        raise ResearchGraphError(f"cannot read research graph {path}: {exc}") from exc
    if shared_store:
        records = select_campaign_rows(records, campaign)
    try:
        return validate_research_graph(records, campaign, with_store_attempts(results, path))
    except ResearchGraphError as exc:
        raise ResearchGraphError(f"invalid research graph at {path}: {exc}") from exc


def validate_research_graph_snapshot(
    payload: bytes,
    path: Path,
    campaign: dict[str, Any],
    results: Sequence[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Validate exactly the bounded bytes that a caller will later identify."""
    if len(payload) > MAX_GRAPH_BYTES:
        raise ResearchGraphError("research graph exceeds its byte limit")
    records = _read_graph_records(
        io.BytesIO(payload), path, require_canonical_eof=True
    )
    try:
        return validate_research_graph(records, campaign, with_store_attempts(results, path))
    except ResearchGraphError as exc:
        raise ResearchGraphError(f"invalid research graph at {path}: {exc}") from exc


def read_research_graph_snapshot(path: Path) -> bytes | None:
    """Read a bounded canonical graph snapshot without following a final symlink."""
    try:
        parent = path.parent.resolve(strict=True)
        directory_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
    except FileNotFoundError:
        return None
    try:
        return read_research_graph_snapshot_at(directory_fd, path.name, path)
    finally:
        os.close(directory_fd)


def read_research_graph_snapshot_at(
    directory_fd: int, name: str, display_path: Path
) -> bytes | None:
    """Read a graph relative to an evaluator-retained directory capability."""
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(name, flags, dir_fd=directory_fd)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise ResearchGraphError(
            f"cannot open research graph {display_path}: {exc}"
        ) from exc
    try:
        with os.fdopen(descriptor, "rb", closefd=True) as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                raise ResearchGraphError(
                    f"research graph is not a regular file: {display_path}"
                )
            payload = handle.read(MAX_GRAPH_BYTES + 1)
    except OSError as exc:
        raise ResearchGraphError(
            f"cannot read research graph {display_path}: {exc}"
        ) from exc
    if len(payload) > MAX_GRAPH_BYTES:
        raise ResearchGraphError("research graph exceeds its byte limit")
    return payload


def commit_research_graph_snapshot(
    path: Path,
    *,
    expected: bytes | None,
    candidate: bytes,
    campaign: dict[str, Any],
    results: Sequence[dict[str, Any]],
) -> None:
    """Atomically install a valid graph only if its canonical input is unchanged."""
    if len(candidate) > MAX_GRAPH_BYTES:
        raise ResearchGraphError("research graph exceeds its byte limit")
    candidate_records = _read_graph_records(
        io.BytesIO(candidate), path, require_canonical_eof=True
    )
    validate_research_graph(candidate_records, campaign, results)

    path.parent.mkdir(parents=True, exist_ok=True)
    directory_fd = os.open(path.parent.resolve(strict=True), os.O_RDONLY | os.O_DIRECTORY)
    try:
        commit_research_graph_snapshot_at(
            directory_fd,
            path.name,
            path,
            expected=expected,
            candidate=candidate,
            campaign=campaign,
            results=results,
        )
    finally:
        os.close(directory_fd)


def commit_research_graph_snapshot_at(
    directory_fd: int,
    name: str,
    display_path: Path,
    *,
    expected: bytes | None,
    candidate: bytes,
    campaign: dict[str, Any],
    results: Sequence[dict[str, Any]],
) -> None:
    """Commit a graph relative to an evaluator-retained directory capability."""
    if len(candidate) > MAX_GRAPH_BYTES:
        raise ResearchGraphError("research graph exceeds its byte limit")
    candidate_records = _read_graph_records(
        io.BytesIO(candidate), display_path, require_canonical_eof=True
    )
    validate_research_graph(candidate_records, campaign, results)

    temporary_name: str | None = None
    try:
        lock_flags = os.O_RDWR | os.O_CREAT
        if hasattr(os, "O_NOFOLLOW"):
            lock_flags |= os.O_NOFOLLOW
        lock_descriptor = os.open(
            f".{name}.lock", lock_flags, 0o600, dir_fd=directory_fd
        )
        with os.fdopen(lock_descriptor, "r+b", closefd=True) as lock_handle:
            fcntl.flock(lock_handle.fileno(), fcntl.LOCK_EX)
            read_flags = os.O_RDONLY
            if hasattr(os, "O_NOFOLLOW"):
                read_flags |= os.O_NOFOLLOW
            try:
                current_descriptor = os.open(name, read_flags, dir_fd=directory_fd)
            except FileNotFoundError:
                current = None
            else:
                with os.fdopen(current_descriptor, "rb", closefd=True) as current_handle:
                    current = current_handle.read(MAX_GRAPH_BYTES + 1)
                if len(current) > MAX_GRAPH_BYTES:
                    raise ResearchGraphError("research graph exceeds its byte limit")
            if current != expected:
                raise ResearchGraphError("research graph changed during the transaction")

            temporary_name = f".{name}.{os.getpid()}.{os.urandom(8).hex()}.tmp"
            temporary_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
            if hasattr(os, "O_NOFOLLOW"):
                temporary_flags |= os.O_NOFOLLOW
            temporary_descriptor = os.open(
                temporary_name, temporary_flags, 0o600, dir_fd=directory_fd
            )
            with os.fdopen(temporary_descriptor, "wb", closefd=True) as temporary:
                temporary.write(candidate)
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


def append_research_record(
    path: Path,
    record: dict[str, Any],
    campaign: dict[str, Any],
    results: Sequence[dict[str, Any]],
) -> dict[str, Any]:
    """Persist only a canonical, campaign-bound, contiguous, evidence-bound record.

    The evaluator overwrites ``admitted_at`` and re-derives the record identity
    before validating the complete graph. Successful return therefore means the
    record is campaign-bound, contiguous, admitted by this append boundary, and
    bound to semantically valid retained attempt evidence. A failed validation
    or read leaves the durable byte stream unchanged.
    """
    if not isinstance(record, dict):
        raise ResearchGraphError("research graph record must be an object")
    _validate_bounded_json_data(record, "research graph record")
    try:
        encoded_record = canonical_json_bytes(record)
    except (RecursionError, TypeError, ValueError) as exc:
        raise ResearchGraphError("research graph record is not bounded JSON data") from exc
    if len(encoded_record) > MAX_GRAPH_LINE_BYTES:
        raise ResearchGraphError("research graph record exceeds its byte limit")
    path.parent.mkdir(parents=True, exist_ok=True)
    directory_fd = os.open(path.parent.resolve(strict=True), os.O_RDONLY | os.O_DIRECTORY)
    try:
        return append_research_record_at(
            directory_fd, path.name, path, record, campaign, results
        )
    finally:
        os.close(directory_fd)


def append_research_record_at(
    directory_fd: int,
    name: str,
    display_path: Path,
    record: dict[str, Any],
    campaign: dict[str, Any],
    results: Sequence[dict[str, Any]],
) -> dict[str, Any]:
    """Append a graph record relative to an opened directory capability."""
    if not isinstance(record, dict):
        raise ResearchGraphError("research graph record must be an object")
    _validate_bounded_json_data(record, "research graph record")
    try:
        encoded_record = canonical_json_bytes(record)
    except (RecursionError, TypeError, ValueError) as exc:
        raise ResearchGraphError("research graph record is not bounded JSON data") from exc
    if len(encoded_record) > MAX_GRAPH_LINE_BYTES:
        raise ResearchGraphError("research graph record exceeds its byte limit")

    temporary_name: str | None = None
    try:
        flags = os.O_RDWR | os.O_CREAT
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        lock_descriptor = os.open(
            f".{name}.lock", flags, 0o600, dir_fd=directory_fd
        )
        with os.fdopen(lock_descriptor, "r+b", closefd=True) as lock_handle:
            fcntl.flock(lock_handle.fileno(), fcntl.LOCK_EX)
            try:
                read_flags = os.O_RDONLY
                if hasattr(os, "O_NOFOLLOW"):
                    read_flags |= os.O_NOFOLLOW
                descriptor = os.open(name, read_flags, dir_fd=directory_fd)
            except FileNotFoundError:
                existing = []
            else:
                with os.fdopen(descriptor, "rb", closefd=True) as handle:
                    existing = _read_graph_records(
                        handle, display_path, require_canonical_eof=True
                    )
            admitted_record = dict(record)
            admitted_record["admitted_at"] = _evaluator_admission_timestamp()
            admitted_record["record_id"] = research_record_id(admitted_record)
            if len(canonical_json_bytes(admitted_record)) > MAX_GRAPH_LINE_BYTES:
                raise ResearchGraphError("research graph record exceeds its byte limit")
            candidate = [*existing, admitted_record]
            # The append boundary owns admitted_at. Shape validation enforces
            # created_at <= admitted_at, and graph validation enforces a
            # monotonic admission ledger. A clock rollback therefore fails
            # before publication instead of making already-retained evidence
            # unreadable later.
            _validate_research_graph_at(candidate, campaign, results)
            payload = b"".join(canonical_json_bytes(item) for item in candidate)
            if len(payload) > MAX_GRAPH_BYTES:
                raise ResearchGraphError("research graph exceeds its byte limit")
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
    return admitted_record


def visible_research_records(
    records: Iterable[dict[str, Any]], *, actor_id: str | None = None, island_id: str | None = None
) -> list[dict[str, Any]]:
    visible: list[dict[str, Any]] = []
    for record in records:
        if record["visibility"] in {"CAMPAIGN", "PUBLIC"}:
            visible.append(record)
        elif island_id is not None and record["island_id"] == island_id:
            visible.append(record)
        elif actor_id is not None and actor_id in (
            record_actor_id(record), record_executor(record)[0]
        ):
            # An agent sees the private records it ran itself: v2 names the
            # contributor in record_actor_id and the server-set executor in
            # provenance.instance_id (internal #345). A None instance never matches.
            visible.append(record)
    return visible


def _display_author(record: dict[str, Any]) -> dict[str, Any]:
    # The site reads {actor_id, role, model}, where actor_id is whoever ran the
    # work (it must equal the attempt's agent_id). A v2 node keeps that shape
    # and adds its contributor; v1 nodes are unchanged.
    if record["schema_version"] != 2:
        return record["author"]
    agent, model = record_executor(record)
    contributor = record["author"]["contributor"]
    return {
        "actor_id": contributor if agent is None else agent,
        "role": record["author"]["role"],
        "model": model,
        "contributor": contributor,
    }


def site_research_graph(
    records: Sequence[dict[str, Any]], *, evidence_class: str
) -> dict[str, Any]:
    # Privacy invariant: private-island content and every field of a seed
    # targeted by a retained REDACT intervention are replaced before entering
    # the public site projection; payloads, evidence, attribution, and refs do
    # not cross this boundary.
    if evidence_class not in {
        "NO_RESEARCH_GRAPH",
        "UNMEASURED_RESEARCH_GRAPH",
        "DEMONSTRATION_FIXTURE",
        "RETAINED_RESEARCH_GRAPH",
    }:
        raise ResearchGraphError("invalid research graph evidence class")
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    visible_ids = {record["record_id"] for record in records}
    by_id = {record["record_id"]: record for record in records}
    intervention_redactions = {
        edge["record_id"]
        for record in records
        if record["record_type"] == "HUMAN_INTERVENTION"
        and record["payload"]["action"] == "REDACT"
        for edge in record["parents"]
        if edge["edge_type"] == "DERIVED_FROM"
    }
    for record in records:
        private_island = record["visibility"] == "ISLAND"
        intervention_redacted = record["record_id"] in intervention_redactions
        redacted = private_island or intervention_redacted
        if private_island:
            redacted_title = f"Private {record['record_type'].replace('_', ' ').title()}"
            redacted_summary = "Content retained inside a private research island."
            redacted_actor = "private-island"
            redacted_island = "private-island"
        else:
            redacted_title = "Redacted Human Seed"
            redacted_summary = "Content removed by a retained human redaction."
            redacted_actor = "redacted-human-seed"
            redacted_island = None
        node = {
            "id": record["record_id"],
            "sequence": record["sequence"],
            "created_at": record["created_at"],
            "admitted_at": record["admitted_at"],
            "type": record["record_type"],
            "title": redacted_title if redacted else record["title"],
            "summary": redacted_summary if redacted else record["summary"],
            "author": {
                "actor_id": redacted_actor,
                "role": record["author"]["role"],
                "model": None,
            } if redacted else _display_author(record),
            "visibility": record["visibility"],
            "island_id": redacted_island if redacted else record["island_id"],
            "redacted": redacted,
            "evidence_refs": [] if redacted else record["evidence_refs"],
            "payload": None if redacted else record["payload"],
        }
        if record["schema_version"] == RECORD_SCHEMA_VERSION_V2:
            node["biomes"] = [] if redacted else record["biomes"]
            if record["record_type"] == "REPRODUCTION":
                # Derived, never stored: false marks a re-measurement (internal #345).
                target = by_id.get(record["payload"]["subject_record_id"])
                node["independent"] = (
                    not redacted and target is not None
                    and reproduction_is_independent(record, target)
                )
        nodes.append(node)
        for edge in record["parents"]:
            if edge["record_id"] in visible_ids:
                projected = {
                    "source": edge["record_id"],
                    "target": record["record_id"],
                    "type": edge["edge_type"],
                }
                # v1 edges stay byte-identical. A usage note is record content,
                # so it is scrubbed with the rest of a redacted record.
                if record["schema_version"] == RECORD_SCHEMA_VERSION_V2:
                    projected["note"] = None if redacted else edge["note"]
                edges.append(projected)
    return {
        "schema_version": GRAPH_SCHEMA_VERSION,
        "truth_label": GRAPH_TRUTH_LABEL,
        "evidence_class": evidence_class,
        "digest": research_graph_digest(records),
        "nodes": nodes,
        "edges": edges,
    }

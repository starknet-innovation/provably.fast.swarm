from __future__ import annotations

import dataclasses
import datetime as dt
import contextlib
import errno
import fcntl
import fnmatch
import hashlib
import hmac
import json
import math
import os
import platform
import re
import select
import shutil
import signal
import stat
import statistics
import struct
import subprocess
import sys
import tempfile
import threading
import time
import types
import uuid
from pathlib import Path, PurePosixPath
from typing import Any, Iterable, Iterator, NoReturn, Sequence

from .inert_gate import classify_candidate_patch, gate_entry
from .research_graph import (
    HOSTED_AGENT_RE,
    is_whole_proof,
    reserved_hosted_agent_id,
    RFC3339_UTC_RE,
    load_research_graph,
    redact_host_local_paths,
    select_campaign_rows,
    site_research_graph,
)
from .oracle_worker import (
    OP_FFT,
    OP_IFFT,
    OP_PREPARE_FFT,
    OP_PREPARE_IFFT,
    OP_PREPARED_FFT,
    OP_PREPARED_IFFT,
    OP_PRELOAD_FFT,
    OP_PRELOAD_IFFT,
    OP_RUN_PRELOADED_FFT,
    OP_RUN_PRELOADED_IFFT,
    OP_RUN_DEFERRED_FFT,
    OP_RUN_DEFERRED_IFFT,
    OP_FETCH_PRELOADED_FFT,
    OP_FETCH_PRELOADED_IFFT,
    OP_CONFIGURE_PINNED_RUNTIME,
    SHAKE256_M31_INPUT_V1,
    OracleRequest,
    OracleResponse,
    generate_protocol_input,
    run_oracle_worker,
    transpose_simd_lanes,
)


ALLOWED_STATUSES = {
    "RESEARCH_CANDIDATE",
    "VALID_NOT_FASTER",
    "REJECTED",
    "INFRASTRUCTURE_FAILED",
}
ALLOWED_EVIDENCE_CLASSES = {"MEASURED_ATTEMPT", "DEMONSTRATION_FIXTURE"}
# Invariant: a reason code never names a promotion, and each terminal status owns its reasons.
FORBIDDEN_REASON_CODES = frozenset({"PROMOTED"})
RESULT_SCHEMA_VERSION = 6
REASON_CODE_TOKEN_RE = re.compile(r"[A-Z][A-Z0-9_]*")
CHECK_GROUPS = ("visible_checks", "reserved_checks", "proof_smoke")
ORACLE_CHECK_GROUPS = (*CHECK_GROUPS, "oracle")
PHASED_ORACLE_TIMING_V1 = "preload-run-fetch-v1"
STABLE_ORACLE_TIMING_V2 = "pinned-warm-preload-run-fetch-v2"
STABLE_ORACLE_TIMING_V3 = "pinned-warm-preload-run-fetch-v3"
STABLE_ORACLE_TIMING_V4 = "pinned-warm-preload-run-fetch-v4"
STABLE_ORACLE_TIMING_MODES = frozenset(
    {STABLE_ORACLE_TIMING_V2, STABLE_ORACLE_TIMING_V3, STABLE_ORACLE_TIMING_V4}
)
DEFERRED_ORACLE_TIMING_MODES = frozenset(
    {STABLE_ORACLE_TIMING_V3, STABLE_ORACLE_TIMING_V4}
)
PHASED_ORACLE_TIMING_MODES = frozenset(
    {PHASED_ORACLE_TIMING_V1, *STABLE_ORACLE_TIMING_MODES}
)
RESEARCH_CANDIDATE_REASONS = frozenset({"IMPROVEMENT_FLOOR_CLEARED"})
VALID_NOT_FASTER_REASONS = frozenset({"IMPROVEMENT_FLOOR_NOT_CLEARED"})
REJECTED_STATIC_REASONS = frozenset({
    "PATCH_APPLY_FAILED",
    "EDIT_SURFACE_VIOLATION",
    "EVALUATION_SOURCE_MUTATED",
    "CANDIDATE_EXECUTION_FAILED",
    # Parent-owned oracle protocol: the candidate's worker violated the
    # evaluator's framing, reported a computation error, or produced bytes that
    # disagree with the identically staged reference worker.
    "ORACLE_WORKER_PROTOCOL",
    "ORACLE_WORKER_ERROR",
    "ORACLE_MISMATCH",
    # Internal issue #99 tier 1: the inert-candidate gate statically proved the patch
    # changes nothing beyond whitespace, so no benchmark time is spent. A
    # cheap tier may kill, never confirm.
    "INERT_PATCH_EMPTY",
    "INERT_PATCH_WHITESPACE_ONLY",
    "INERT_PATCH_SELF_CANCELING",
})
REJECTED_CHECK_GROUP_REASONS = frozenset(f"{group.upper()}_FAILED" for group in ORACLE_CHECK_GROUPS)
IDENTITY_MAX_FILE_BYTES = 64 * 1024 * 1024
IDENTITY_MAX_ENTRIES = 100_000
IDENTITY_MAX_TOTAL_BYTES = 32 * 1024 ** 3
MAX_CANDIDATE_PATCH_BYTES = 10_000_000
INFRASTRUCTURE_FAILED_REASONS = frozenset({
    "ATTEMPT_NOT_COMPLETED",
    "CHECK_RESOURCE_LIMIT",
    "CHECK_TOOL_FAILURE",
    "CHECK_INFRASTRUCTURE_FAILURE",
    "UNSTABLE_MEASUREMENT",
    "RUNNER_FAILED",
    "UNEXPECTED_RUNNER_FAILURE",
    "RUNNER_IDENTITY_CHANGED",
    "TOOL_IDENTITY_CHANGED",
    "ACTIVATION_AUTHORIZATION_CHANGED",
    "INSUFFICIENT_DISK",
    "NOISY_HOST",
    # The evaluator-staged reference worker itself failed; the candidate never
    # got a fair comparison, so the attempt is infrastructure, not rejection.
    "ORACLE_REFERENCE_WORKER_FAILURE",
    "ORACLE_WORKER_INFRASTRUCTURE",
    # The runner requested a containment boundary (internal issue #90) that the host
    # cannot provide; there is no silent fallback to a weaker boundary.
    "ORACLE_CONTAINMENT_UNAVAILABLE",
    # An evaluator-owned resource boundary (CPU, memory, PIDs, workspace,
    # stderr, wall) fired under supervised containment: infrastructure,
    # never a candidate rejection.
    "ORACLE_RESOURCE_LIMIT",
    # The frozen baseline did not receive the CPU service or timed duration
    # required for a fair comparison. Candidate-side service is not a general
    # gate because a real optimization may legitimately consume less CPU.
    "INSUFFICIENT_CPU_SERVICE",
    "TIMED_WINDOW_TOO_SHORT",
})
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$")
AGENT_MODEL_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9 .:_/+~-]{0,127}")
REQUIRED_FORBIDDEN_PATTERNS = {
    ".cargo/**",
    "**/Cargo.toml",
    "**/Cargo.lock",
    "**/build.rs",
    "**/benches/**",
    "**/tests/**",
    "rust-toolchain.toml",
}
PART_REPLACEABILITIES = frozenset({"FIXED", "INTERNALS_REPLACEABLE", "REPLACEABLE"})
# Soundness-critical upstream regions, enumerated against the pinned upstream
# tree. A campaign may name them as parts for description, but never as
# replaceable: a candidate permitted to edit the statement, the transcript, the
# verifier or the commitment machinery could clear the improvement floor by
# making proofs invalid, which is a broken prover rather than a faster one.
# Entries are exact files or directory roots; siblings such as `core/fields` and
# `core/poly` are deliberately absent because they are computational, and a
# bit-identical faster implementation of them is a legitimate future campaign.
# `prover/` mirrors `core/` upstream (both carry air, channel, fri, pcs, vcs and
# vcs_lifted) and `prover/` is the tree campaigns actually edit, so both sides
# are listed. `prover/lookups` is included as the fail-closed default; it is the
# one debatable entry and can be dropped if a Stwo maintainer judges the lookup
# argument to be output-equality checkable.
SOUNDNESS_CRITICAL_PATHS = (
    "crates/stwo/src/core/air",
    "crates/stwo/src/core/channel",
    "crates/stwo/src/core/pcs",
    "crates/stwo/src/core/vcs",
    "crates/stwo/src/core/vcs_lifted",
    "crates/stwo/src/core/constraints.rs",
    "crates/stwo/src/core/fri.rs",
    "crates/stwo/src/core/proof.rs",
    "crates/stwo/src/core/proof_of_work.rs",
    "crates/stwo/src/core/queries.rs",
    "crates/stwo/src/core/verifier.rs",
    "crates/stwo/src/prover/air",
    "crates/stwo/src/prover/channel",
    "crates/stwo/src/prover/lookups",
    "crates/stwo/src/prover/pcs",
    "crates/stwo/src/prover/vcs",
    "crates/stwo/src/prover/vcs_lifted",
    "crates/stwo/src/prover/fri.rs",
)
LEGACY_RUNNER_IDENTITY_FILES = (
    "pvfast_lab/__init__.py",
    "pvfast_lab/__main__.py",
    "pvfast_lab/cli.py",
    "pvfast_lab/core.py",
    "scripts/criterion_metric.py",
    "scripts/lab.py",
)
RUNNER_IDENTITY_FILES = (*LEGACY_RUNNER_IDENTITY_FILES, "pvfast_lab/inert_gate.py")
PROFILE_RUNNER_IDENTITY_FILES = (*LEGACY_RUNNER_IDENTITY_FILES, "scripts/profile_upstream.py")
ORACLE_RUNNER_IDENTITY_FILES = (
    *RUNNER_IDENTITY_FILES,
    "oracle/oracle_bench.rs",
    "oracle/oracle_worker.rs",
    "pvfast_lab/oracle_worker.py",
    "pvfast_lab/oracle_containment.py",
)
FAST_INPUT_ORACLE_RUNNER_IDENTITY_FILES = (
    *ORACLE_RUNNER_IDENTITY_FILES,
    "pvfast_lab/supervision.py",
)


def oracle_runner_identity_files(campaign: dict[str, Any]) -> tuple[str, ...]:
    if campaign.get("oracle_protocol", {}).get("input_generation") == "shake256-m31-v1":
        return FAST_INPUT_ORACLE_RUNNER_IDENTITY_FILES
    return ORACLE_RUNNER_IDENTITY_FILES


PROFILE_MATRIX = (
    ("simd_ifft_2_20", "fft", "iffts/simd ifft/20", "iffts/simd ifft/20"),
    ("quotient_accumulation", "fri_quotients", "accumulate_numerators", "accumulate_numerators"),
    ("simd_merkle", "merkle", "simd merkle", "simd merkle"),
)


class CampaignError(ValueError):
    pass


class InfrastructureError(RuntimeError):
    pass


class EvaluationSourceMutationError(CampaignError):
    pass


class OracleMeasurementFailure(RuntimeError):
    def __init__(self, status: str, reason_code: str, detail: str) -> None:
        super().__init__(detail)
        self.status = status
        self.reason_code = reason_code
        self.detail = detail


@dataclasses.dataclass(frozen=True)
class CommandResult:
    argv: list[str]
    returncode: int
    duration_seconds: float
    timed_out: bool
    output_exceeded: bool
    log_path: str
    output_tail: str


def canonical_json_bytes(value: Any) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def parse_snapshot_commitment(
    payload: bytes, *, expected_count: int, expected_output_bytes: int
) -> list[dict[str, Any]]:
    """Decode the compact commitment emitted inside the timed run response."""
    entry_size = 8 + hashlib.sha256().digest_size
    expected_size = 4 + expected_count * entry_size
    if len(payload) != expected_size:
        raise ValueError("snapshot commitment has an invalid size")
    (count,) = struct.unpack_from("<I", payload)
    if count != expected_count:
        raise ValueError("snapshot commitment has an invalid output count")
    entries: list[dict[str, Any]] = []
    offset = 4
    for _ in range(count):
        (byte_count,) = struct.unpack_from("<Q", payload, offset)
        offset += 8
        digest = payload[offset : offset + hashlib.sha256().digest_size].hex()
        offset += hashlib.sha256().digest_size
        if byte_count != expected_output_bytes:
            raise ValueError("snapshot commitment has an invalid output size")
        entries.append({"bytes": byte_count, "sha256": digest})
    return entries


def parse_run_completion(payload: bytes, *, expected_count: int) -> int:
    """Decode the compact completion marker emitted before deferred fetch."""
    if len(payload) != 4:
        raise ValueError("run completion has an invalid size")
    (count,) = struct.unpack("<I", payload)
    if count != expected_count:
        raise ValueError("run completion has an invalid output count")
    return count


def encode_pinned_runtime_request(cpus: Sequence[int]) -> bytes:
    if (
        not cpus
        or len(cpus) > 64
        or list(cpus) != sorted(set(cpus))
        or any(type(cpu) is not int or not 0 <= cpu <= 4095 for cpu in cpus)
    ):
        raise ValueError("pinned runtime CPU set is invalid")
    return struct.pack(f"<{len(cpus) + 1}I", len(cpus), *cpus)


def parse_pinned_runtime_binding(
    payload: bytes, *, expected_cpus: Sequence[int]
) -> list[int]:
    expected = encode_pinned_runtime_request(expected_cpus)
    if payload != expected:
        raise ValueError("pinned runtime binding does not match the frozen CPU set")
    return list(expected_cpus)


def source_file_set_identity(lab_root: Path, relative_paths: Sequence[str]) -> dict[str, Any]:
    files: dict[str, str] = {}
    for relative in relative_paths:
        path = lab_root / relative
        if not path.is_file() or path.is_symlink():
            raise InfrastructureError(f"runner identity file is unavailable: {relative}")
        files[relative] = sha256_file(path)
    return {
        "schema_version": 1,
        "identity_type": "SOURCE_FILE_SET_SHA256",
        "files": files,
        "digest": sha256_bytes(canonical_json_bytes(files)),
    }


def runner_identity(lab_root: Path, files: Sequence[str] = RUNNER_IDENTITY_FILES) -> dict[str, Any]:
    return source_file_set_identity(lab_root, files)


def profile_runner_identity(lab_root: Path) -> dict[str, Any]:
    return source_file_set_identity(lab_root, PROFILE_RUNNER_IDENTITY_FILES)


def _validate_source_file_set_identity(
    identity: Any, expected_files: Sequence[str], context: str
) -> None:
    if not isinstance(identity, dict):
        raise CampaignError(f"invalid {context} identity")
    _require_keys(identity, {"schema_version", "identity_type", "files", "digest"}, context)
    if identity["schema_version"] != 1 or identity["identity_type"] != "SOURCE_FILE_SET_SHA256":
        raise CampaignError(f"unsupported {context} identity")
    files = identity["files"]
    if not isinstance(files, dict) or set(files) != set(expected_files):
        raise CampaignError(f"{context} identity file set mismatch")
    if not all(
        _safe_pattern(path) and re.fullmatch(r"[0-9a-f]{64}", str(digest))
        for path, digest in files.items()
    ):
        raise CampaignError(f"invalid {context} file identity")
    if identity["digest"] != sha256_bytes(canonical_json_bytes(files)):
        raise CampaignError(f"{context} identity digest mismatch")


def load_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise CampaignError(f"cannot read JSON {path}: {exc}") from exc


def _require_keys(value: dict[str, Any], required: set[str], context: str) -> None:
    missing = required - value.keys()
    unknown = value.keys() - required
    if missing or unknown:
        raise CampaignError(
            f"{context} keys mismatch; missing={sorted(missing)}, unknown={sorted(unknown)}"
        )


def edit_policy_digest(campaign: dict[str, Any]) -> str:
    # Invariant: the edit policy is content-addressed so an attempt binds the exact
    # allowed and forbidden surfaces it was judged against, not just a campaign label.
    material = {
        "edit_policy_version": campaign.get("edit_policy_version", ""),
        "allowed_paths": campaign["challenge"]["allowed_paths"],
        "forbidden_paths": campaign["challenge"]["forbidden_paths"],
    }
    if "parts" in campaign["challenge"]:
        # Absent, never empty: a campaign that declares no parts index must hash
        # exactly as it did before, so no frozen digest or retained result moves.
        material["parts"] = campaign["challenge"]["parts"]
    return sha256_bytes(canonical_json_bytes(material))


def _is_soundness_critical(path: str) -> bool:
    # Matches an exact file, anything under a directory root, and any glob that
    # covers either. `core/fri.rs` is a file, not a directory: a trailing-slash
    # prefix would silently miss the most soundness-critical component there is.
    base = path.rstrip("*").rstrip("/")
    if not base:
        return True
    return any(
        base == root or base.startswith(f"{root}/") or root.startswith(f"{base}/")
        for root in SOUNDNESS_CRITICAL_PATHS
    )


def _validate_parts(parts: Any, allowed: list[str], forbidden: list[str]) -> None:
    # Parts are descriptive labels over the edit policy. They never widen it:
    # `classify_paths` is unchanged and never reads them.
    if not isinstance(parts, list) or not parts:
        raise CampaignError("challenge parts must be a non-empty list")
    seen: set[str] = set()
    for part in parts:
        if not isinstance(part, dict):
            raise CampaignError("challenge part must be an object")
        _require_keys(part, {"id", "title", "paths", "replaceability", "fixed_interface"}, "challenge part")
        if not isinstance(part["id"], str) or not SAFE_ID_RE.fullmatch(part["id"]):
            raise CampaignError("challenge part id must be a safe identifier")
        if part["id"] in seen:
            raise CampaignError(f"duplicate challenge part id: {part['id']}")
        seen.add(part["id"])
        for key in ("title", "fixed_interface"):
            if not isinstance(part[key], str) or not part[key].strip():
                raise CampaignError(f"challenge part {key} must be a non-empty string")
        # Membership first requires a hashable string: an array or object would
        # raise TypeError and escape the campaign-error contract.
        if not isinstance(part["replaceability"], str) or part["replaceability"] not in PART_REPLACEABILITIES:
            raise CampaignError("invalid challenge part replaceability")
        paths = part["paths"]
        if not isinstance(paths, list) or not paths or not all(_safe_pattern(item) for item in paths):
            raise CampaignError("challenge part paths must contain safe relative patterns")
        for path in paths:
            # Containment: a part may only label a region the policy already
            # describes; it can never introduce one.
            if not any(path_matches(path, pattern) for pattern in (*allowed, *forbidden)):
                raise CampaignError(f"challenge part path is outside the edit policy: {path}")
            if part["replaceability"] == "FIXED":
                continue
            if _is_soundness_critical(path):
                raise CampaignError(f"soundness-critical path cannot be replaceable: {path}")
            # A replaceable part must name something a candidate may actually
            # edit, so a forbidden region cannot be relabelled as replaceable.
            if not any(path_matches(path, pattern) for pattern in allowed) or any(
                path_matches(path, pattern) for pattern in forbidden
            ):
                raise CampaignError(f"replaceable part path is not admissible: {path}")


def _validate_command(command: Any, context: str, toolchain: str) -> None:
    if not isinstance(command, list) or not command:
        raise CampaignError(f"{context} must be a non-empty argv array")
    if not all(isinstance(token, str) and token and "\0" not in token for token in command):
        raise CampaignError(f"{context} contains an invalid token")
    if command[0] not in {"{cargo}", "{python}"}:
        raise CampaignError(f"{context} executable must be evaluator-owned {{cargo}} or {{python}}")
    if command[0] == "{python}" and command[1:3] != ["-I", "-S"]:
        raise CampaignError(f"{context} Python command must begin with {{python}} -I -S")
    if command[0] == "{cargo}" and command[1:2] != [f"+{toolchain}"]:
        raise CampaignError(f"{context} Cargo command must use +{toolchain}")


def validate_campaign(campaign: Any) -> dict[str, Any]:
    if not isinstance(campaign, dict):
        raise CampaignError("campaign must be an object")
    _require_keys(
        campaign,
        {"schema_version", "campaign_id", "title", "truth_label", "upstream", "challenge", "commands", "measurement"}
        | ({"edit_policy_version"} if "edit_policy_version" in campaign else set())
        | ({"oracle_protocol"} if "oracle_protocol" in campaign else set())
        | ({"activation"} if "activation" in campaign else set()),
        "campaign",
    )
    if campaign["schema_version"] != 1:
        raise CampaignError("unsupported campaign schema")
    if not isinstance(campaign["campaign_id"], str) or not SAFE_ID_RE.fullmatch(campaign["campaign_id"]):
        raise CampaignError("invalid campaign_id")
    if campaign["truth_label"] != "RESEARCH_ONLY_NOT_PROMOTED":
        raise CampaignError("campaign must carry the research-only truth label")
    if "activation" in campaign:
        # Activation invariant: a calibration-required campaign is structurally
        # valid for inspection, but the ordinary candidate path must reject it.
        activation = campaign["activation"]
        if not isinstance(activation, dict):
            raise CampaignError("campaign activation must be an object")
        _require_keys(
            activation,
            {
                "state",
                "authority_algorithm",
                "authority_public_key_sha256",
                "containment_profile",
                "policy_version",
                "sessions_required",
            },
            "campaign activation",
        )
        if activation["state"] != "CALIBRATION_REQUIRED":
            raise CampaignError("unsupported campaign activation state")
        if activation["authority_algorithm"] != "ed25519-rfc8032-v1":
            raise CampaignError("unsupported campaign activation authority")
        if (
            not isinstance(activation["authority_public_key_sha256"], str)
            or re.fullmatch(
                r"[0-9a-f]{64}", activation["authority_public_key_sha256"]
            )
            is None
        ):
            raise CampaignError("campaign activation authority is invalid")
        if activation["containment_profile"] != "cgroup-supervised":
            raise CampaignError("Linux x86 activation requires cgroup supervision")
        if activation["policy_version"] != "linux-x86-aa-v1":
            raise CampaignError("unsupported campaign activation policy")
        if activation["sessions_required"] != 3:
            raise CampaignError("Linux x86 activation requires exactly three sessions")
    if "edit_policy_version" in campaign and (
        not isinstance(campaign["edit_policy_version"], str)
        or not SAFE_ID_RE.fullmatch(campaign["edit_policy_version"])
    ):
        raise CampaignError("edit_policy_version must be a safe identifier")

    upstream = campaign["upstream"]
    if not isinstance(upstream, dict):
        raise CampaignError("upstream must be an object")
    _require_keys(upstream, {"repository", "commit", "tree", "toolchain"}, "upstream")
    if not isinstance(upstream["repository"], str) or not upstream["repository"].startswith("https://github.com/"):
        raise CampaignError("upstream repository must be an HTTPS GitHub URL")
    if not isinstance(upstream["commit"], str) or not SHA_RE.fullmatch(upstream["commit"]):
        raise CampaignError("upstream commit must be a lowercase full SHA")
    if not isinstance(upstream["tree"], str) or not SHA_RE.fullmatch(upstream["tree"]):
        raise CampaignError("upstream tree must be a lowercase full SHA")
    if not isinstance(upstream["toolchain"], str) or not upstream["toolchain"].startswith("nightly-"):
        raise CampaignError("toolchain must be an exact nightly date")

    challenge = campaign["challenge"]
    if not isinstance(challenge, dict):
        raise CampaignError("challenge must be an object")
    _require_keys(
        challenge,
        {"summary", "selection_basis", "allowed_paths", "forbidden_paths"}
        | ({"parts"} if "parts" in challenge else set()),
        "challenge",
    )
    allowed = challenge["allowed_paths"]
    forbidden = challenge["forbidden_paths"]
    if not isinstance(allowed, list) or not allowed or not all(_safe_pattern(item) for item in allowed):
        raise CampaignError("allowed_paths must contain safe relative patterns")
    if not isinstance(forbidden, list) or not all(_safe_pattern(item) for item in forbidden):
        raise CampaignError("forbidden_paths must contain safe relative patterns")
    if not REQUIRED_FORBIDDEN_PATTERNS.issubset(set(forbidden)):
        missing = sorted(REQUIRED_FORBIDDEN_PATTERNS - set(forbidden))
        raise CampaignError(f"forbidden_paths misses required controls: {missing}")
    for path in allowed:
        if any(path_matches(path, pattern) for pattern in forbidden):
            raise CampaignError(f"allowed path is also forbidden: {path}")
    if "parts" in challenge:
        _validate_parts(challenge["parts"], allowed, forbidden)

    commands = campaign["commands"]
    if not isinstance(commands, dict):
        raise CampaignError("commands must be an object")
    _require_keys(
        commands,
        {"visible_checks", "reserved_checks", "proof_smoke", "benchmark"}
        | ({"oracle"} if isinstance(campaign, dict) and isinstance(campaign.get("commands"), dict) and isinstance(campaign["commands"].get("oracle"), list) else set()),
        "commands",
    )
    oracle_campaign = isinstance(commands.get("oracle"), list)
    if oracle_campaign and not commands["oracle"]:
        raise CampaignError("oracle command group must be non-empty")
    if oracle_campaign and "edit_policy_version" not in campaign:
        raise CampaignError("oracle campaigns must bind an edit policy version")
    paired_oracle_protocol = False
    stable_oracle_protocol = False
    service_qualified_oracle_protocol = False
    if oracle_campaign:
        # Fail closed: an oracle campaign that does not declare the parent-owned
        # protocol leg would silently regress to trusting the candidate bench's
        # own exit code (internal issue #78), so the declaration is mandatory.
        protocol = campaign.get("oracle_protocol")
        if not isinstance(protocol, dict):
            raise CampaignError("oracle campaigns must declare an oracle_protocol section")
        paired_oracle_protocol = "operations" in protocol
        phased_oracle_protocol = "timing_mode" in protocol
        versioned_input = "input_generation" in protocol
        quota_headroom = "cpu_quota_headroom_slots" in protocol
        stable_oracle_protocol = (
            protocol.get("timing_mode") in STABLE_ORACLE_TIMING_MODES
        )
        service_qualified_oracle_protocol = (
            protocol.get("timing_mode") == STABLE_ORACLE_TIMING_V4
        )
        _require_keys(
            protocol,
            {
                "verify_logs",
                "wall_seconds",
                "build_command_index",
                "measurement_log",
                "requests_per_sample",
            }
            | ({"operations"} if paired_oracle_protocol else set())
            | ({"timing_mode"} if phased_oracle_protocol else set())
            | ({"input_generation"} if versioned_input else set())
            | ({"cpu_quota_headroom_slots"} if quota_headroom else set())
            | (
                {"warmup_requests_per_sample", "thread_pinning"}
                if stable_oracle_protocol
                else set()
            )
            | (
                {"worker_memory_bytes", "baseline_minimum_timed_seconds"}
                if service_qualified_oracle_protocol
                else set()
            ),
            "oracle_protocol",
        )
        verify_logs = protocol.get("verify_logs")
        wall_seconds = protocol.get("wall_seconds")
        build_index = protocol.get("build_command_index")
        measurement_log = protocol.get("measurement_log")
        requests_per_sample = protocol.get("requests_per_sample")
        operations = protocol.get("operations")
        timing_mode = protocol.get("timing_mode")
        input_generation = protocol.get("input_generation")
        cpu_quota_headroom_slots = protocol.get("cpu_quota_headroom_slots")
        warmup_requests_per_sample = protocol.get("warmup_requests_per_sample")
        thread_pinning = protocol.get("thread_pinning")
        worker_memory_bytes = protocol.get("worker_memory_bytes")
        baseline_minimum_timed_seconds = protocol.get(
            "baseline_minimum_timed_seconds"
        )
        if (
            not isinstance(verify_logs, list)
            or not verify_logs
            or not all(
                isinstance(log_size, int) and not isinstance(log_size, bool) and 5 <= log_size <= 24
                for log_size in verify_logs
            )
            or len(set(verify_logs)) != len(verify_logs)
        ):
            raise CampaignError("oracle_protocol.verify_logs must be unique integers in [5, 24]")
        if versioned_input and any(log_size > 23 for log_size in verify_logs):
            raise CampaignError(
                "oracle_protocol.verify_logs exceeds the versioned input generator limit of 23"
            )
        if (
            not isinstance(wall_seconds, (int, float))
            or isinstance(wall_seconds, bool)
            or not 1 <= wall_seconds <= 3600
        ):
            raise CampaignError("oracle_protocol.wall_seconds must be a number in [1, 3600]")
        if (
            not isinstance(build_index, int)
            or isinstance(build_index, bool)
            or not 0 <= build_index < len(commands["oracle"])
        ):
            raise CampaignError(
                "oracle_protocol.build_command_index must index the oracle command that builds the worker"
            )
        if (
            not isinstance(measurement_log, int)
            or isinstance(measurement_log, bool)
            or not 5 <= measurement_log <= 23
            or measurement_log not in verify_logs
        ):
            raise CampaignError(
                "oracle_protocol.measurement_log must be a verified integer in [5, 23]"
            )
        if (
            not isinstance(requests_per_sample, int)
            or isinstance(requests_per_sample, bool)
            or not 1 <= requests_per_sample <= 64
        ):
            raise CampaignError(
                "oracle_protocol.requests_per_sample must be an integer in [1, 64]"
            )
        if paired_oracle_protocol and operations != ["ifft", "fft"]:
            raise CampaignError(
                "oracle_protocol.operations must be exactly ['ifft', 'fft']"
            )
        if phased_oracle_protocol and (
            not paired_oracle_protocol
            or timing_mode not in PHASED_ORACLE_TIMING_MODES
        ):
            raise CampaignError(
                "oracle_protocol.timing_mode requires a supported paired phased protocol"
            )
        if versioned_input and (
            not service_qualified_oracle_protocol
            or input_generation != SHAKE256_M31_INPUT_V1
        ):
            raise CampaignError(
                "oracle_protocol.input_generation requires the reviewed v4 SHAKE256 generator"
            )
        if quota_headroom and (
            not versioned_input
            or type(cpu_quota_headroom_slots) is not int
            or cpu_quota_headroom_slots != 1
        ):
            raise CampaignError(
                "oracle_protocol.cpu_quota_headroom_slots requires one reviewed v4 slot"
            )
        if stable_oracle_protocol and (
            type(warmup_requests_per_sample) is not int
            or not 1
            <= warmup_requests_per_sample
            <= min(16, requests_per_sample)
            or thread_pinning != "rayon-per-thread-linux-v1"
        ):
            raise CampaignError(
                "stable oracle timing requires bounded in-process warmups and exact thread pinning"
            )
        # The v4 memory and duration bounds are campaign policy, never
        # inferred from a worker response or from host availability.
        if service_qualified_oracle_protocol and (
            type(worker_memory_bytes) is not int
            or not 2 * 1024**3 <= worker_memory_bytes <= 16 * 1024**3
            or not isinstance(baseline_minimum_timed_seconds, (int, float))
            or isinstance(baseline_minimum_timed_seconds, bool)
            or not math.isfinite(baseline_minimum_timed_seconds)
            or not 0.05 <= baseline_minimum_timed_seconds <= 10.0
        ):
            raise CampaignError(
                "service-qualified oracle timing requires a 2-16 GiB worker "
                "memory limit and a baseline timed floor in [0.05, 10.0] seconds"
            )
        campaign["oracle_protocol"] = {
            "verify_logs": verify_logs,
            "wall_seconds": float(wall_seconds),
            "build_command_index": build_index,
            "measurement_log": measurement_log,
            "requests_per_sample": requests_per_sample,
            **({"operations": operations} if paired_oracle_protocol else {}),
            **({"timing_mode": timing_mode} if phased_oracle_protocol else {}),
            **({"input_generation": input_generation} if versioned_input else {}),
            **(
                {"cpu_quota_headroom_slots": cpu_quota_headroom_slots}
                if quota_headroom
                else {}
            ),
            **(
                {
                    "warmup_requests_per_sample": warmup_requests_per_sample,
                    "thread_pinning": thread_pinning,
                }
                if stable_oracle_protocol
                else {}
            ),
            **(
                {
                    "worker_memory_bytes": worker_memory_bytes,
                    "baseline_minimum_timed_seconds": float(
                        baseline_minimum_timed_seconds
                    ),
                }
                if service_qualified_oracle_protocol
                else {}
            ),
        }
    for group in CHECK_GROUPS:
        if not isinstance(commands[group], list) or not commands[group]:
            raise CampaignError(f"{group} must be a non-empty command list")
        for index, command in enumerate(commands[group]):
            _validate_command(command, f"{group}[{index}]", upstream["toolchain"])
    _validate_command(commands["benchmark"], "benchmark", upstream["toolchain"])
    if oracle_campaign:
        for index, command in enumerate(commands["oracle"]):
            _validate_command(command, f"oracle[{index}]", upstream["toolchain"])
    benchmark = commands["benchmark"]
    if any(token.endswith("/criterion_metric.py") for token in benchmark):
        expected = ["--toolchain", upstream["toolchain"]]
        if not any(benchmark[index:index + 2] == expected for index in range(len(benchmark) - 1)):
            raise CampaignError("Criterion benchmark must use the declared toolchain")

    measurement = campaign["measurement"]
    if not isinstance(measurement, dict):
        raise CampaignError("measurement must be an object")
    _require_keys(
        measurement,
        {
            "pairs", "warmup_runs", "statistic", "max_relative_mad", "minimum_speedup",
            "timeout_seconds", "max_log_bytes", "min_free_disk_bytes", "environment",
            "host_policy",
        }
        | ({"quiet_preflight", "cross_block_max_deviation"} if measurement.get("quiet_preflight") else set())
        | ({"per_operation_minimum_speedup"} if paired_oracle_protocol else set())
        | ({"cpu_affinity"} if "cpu_affinity" in measurement else set())
        | ({"cpu_topology"} if "cpu_topology" in measurement else set())
        | ({"quiet_host"} if "quiet_host" in measurement else set())
        | (
            {"timed_cpu_service"}
            if service_qualified_oracle_protocol
            else set()
        ),
        "measurement",
    )
    if not isinstance(measurement["pairs"], int) or not 1 <= measurement["pairs"] <= 20:
        raise CampaignError("pairs must be in [1, 20]")
    if not isinstance(measurement["warmup_runs"], int) or not 0 <= measurement["warmup_runs"] <= 5:
        raise CampaignError("warmup_runs must be in [0, 5]")
    if stable_oracle_protocol and measurement["warmup_runs"] != 0:
        raise CampaignError(
            "stable oracle timing performs warmups inside each measured worker"
        )
    if measurement["statistic"] != "median":
        raise CampaignError("only median is supported")
    for key in ("max_relative_mad", "minimum_speedup"):
        if not isinstance(measurement[key], (int, float)) or not math.isfinite(measurement[key]):
            raise CampaignError(f"{key} must be finite")
    if not 0 <= measurement["max_relative_mad"] <= 0.5:
        raise CampaignError("max_relative_mad must be in [0, 0.5]")
    if not 1 <= measurement["minimum_speedup"] <= 10:
        raise CampaignError("minimum_speedup must be in [1, 10]")
    if paired_oracle_protocol:
        operation_floors = measurement["per_operation_minimum_speedup"]
        if (
            not isinstance(operation_floors, dict)
            or set(operation_floors) != {"ifft", "fft"}
            or any(
                not isinstance(value, (int, float))
                or isinstance(value, bool)
                or not math.isfinite(value)
                or not 0.5 <= value <= 1.0
                for value in operation_floors.values()
            )
        ):
            raise CampaignError(
                "per_operation_minimum_speedup must contain finite ifft/fft floors in [0.5, 1.0]"
            )
        measurement["per_operation_minimum_speedup"] = {
            operation: float(operation_floors[operation])
            for operation in ("ifft", "fft")
        }
    if service_qualified_oracle_protocol:
        timed_cpu_service = measurement["timed_cpu_service"]
        if not isinstance(timed_cpu_service, dict):
            raise CampaignError("timed_cpu_service must be an object")
        _require_keys(
            timed_cpu_service,
            {"minimum_baseline_utilization", "aa_equivalence_floor"},
            "timed_cpu_service",
        )
        if any(
            not isinstance(timed_cpu_service[key], (int, float))
            or isinstance(timed_cpu_service[key], bool)
            or not math.isfinite(timed_cpu_service[key])
            or not 0.9 <= timed_cpu_service[key] <= 1.0
            for key in (
                "minimum_baseline_utilization",
                "aa_equivalence_floor",
            )
        ):
            raise CampaignError(
                "timed_cpu_service ratios must be finite values in [0.9, 1.0]"
            )
        measurement["timed_cpu_service"] = {
            "minimum_baseline_utilization": float(
                timed_cpu_service["minimum_baseline_utilization"]
            ),
            "aa_equivalence_floor": float(
                timed_cpu_service["aa_equivalence_floor"]
            ),
        }
    if not isinstance(measurement["timeout_seconds"], int) or not 1 <= measurement["timeout_seconds"] <= 7200:
        raise CampaignError("timeout_seconds must be in [1, 7200]")
    if not isinstance(measurement["max_log_bytes"], int) or not 1024 <= measurement["max_log_bytes"] <= 20_000_000:
        raise CampaignError("max_log_bytes must be in [1024, 20000000]")
    if (
        not isinstance(measurement["min_free_disk_bytes"], int)
        or not 1 <= measurement["min_free_disk_bytes"] <= 2**50
    ):
        raise CampaignError("min_free_disk_bytes must be a positive byte count")
    if measurement.get("quiet_preflight") is not None and not isinstance(
        measurement["quiet_preflight"], bool
    ):
        raise CampaignError("quiet_preflight must be a boolean")
    if "cross_block_max_deviation" in measurement and (
        not isinstance(measurement["cross_block_max_deviation"], (int, float))
        or not math.isfinite(measurement["cross_block_max_deviation"])
        or not 0 < measurement["cross_block_max_deviation"] <= 0.5
    ):
        raise CampaignError("cross_block_max_deviation must be a finite ratio in (0, 0.5]")
    quiet_host = measurement.get("quiet_host")
    if quiet_host is not None:
        quiet_host_required = {
            "max_load_1m",
            "settle_timeout_seconds",
            "poll_interval_seconds",
            "required_consecutive_observations",
        }
        quiet_host_allowed = quiet_host_required | {"settle_before_each_block"}
        if (
            not isinstance(quiet_host, dict)
            or not quiet_host_required.issubset(quiet_host)
            or not set(quiet_host).issubset(quiet_host_allowed)
        ):
            raise CampaignError(
                "measurement.quiet_host has missing or unknown fields"
            )
        if (
            not isinstance(quiet_host["max_load_1m"], (int, float))
            or isinstance(quiet_host["max_load_1m"], bool)
            or not math.isfinite(quiet_host["max_load_1m"])
            or not 0 < quiet_host["max_load_1m"] <= 32
        ):
            raise CampaignError("quiet_host.max_load_1m must be in (0, 32]")
        for key, low, high in (
            ("settle_timeout_seconds", 1, 1800),
            ("poll_interval_seconds", 1, 60),
            ("required_consecutive_observations", 1, 10),
        ):
            if type(quiet_host[key]) is not int or not low <= quiet_host[key] <= high:
                raise CampaignError(f"quiet_host.{key} must be in [{low}, {high}]")
        if "settle_before_each_block" in quiet_host and type(
            quiet_host["settle_before_each_block"]
        ) is not bool:
            raise CampaignError("quiet_host.settle_before_each_block must be a boolean")
        measurement["quiet_host"] = {
            "max_load_1m": float(quiet_host["max_load_1m"]),
            "settle_timeout_seconds": quiet_host["settle_timeout_seconds"],
            "poll_interval_seconds": quiet_host["poll_interval_seconds"],
            "required_consecutive_observations": quiet_host[
                "required_consecutive_observations"
            ],
        }
        if "settle_before_each_block" in quiet_host:
            measurement["quiet_host"]["settle_before_each_block"] = quiet_host[
                "settle_before_each_block"
            ]
    environment = measurement["environment"]
    if not isinstance(environment, dict) or not environment:
        raise CampaignError("environment must be a non-empty object")
    for key, value in environment.items():
        if not re.fullmatch(r"[A-Z][A-Z0-9_]*", key) or not isinstance(value, str) or "\0" in value:
            raise CampaignError("invalid measurement environment")
    host_policy = measurement["host_policy"]
    if not isinstance(host_policy, dict):
        raise CampaignError("host_policy must be an object")
    _require_keys(
        host_policy,
        {
            "system", "machine", "cpu_model", "host_model", "logical_cpu_count",
            "kernel_version", "physical_cpu_count", "memory_bytes", "cpu_features",
            "power_policy",
        },
        "host_policy",
    )
    if not all(
        isinstance(host_policy[key], str) and host_policy[key]
        for key in ("system", "machine", "cpu_model", "host_model", "kernel_version",
                    "cpu_features", "power_policy")
    ):
        raise CampaignError("host_policy string fields must be non-empty")
    if not isinstance(host_policy["logical_cpu_count"], int) or host_policy["logical_cpu_count"] < 1:
        raise CampaignError("host_policy logical_cpu_count must be positive")
    if host_policy["physical_cpu_count"] is not None and (
        not isinstance(host_policy["physical_cpu_count"], int)
        or host_policy["physical_cpu_count"] < 1
    ):
        raise CampaignError("host_policy physical_cpu_count must be positive or null")
    if not isinstance(host_policy["memory_bytes"], int) or not 1 <= host_policy["memory_bytes"] <= 2**50:
        raise CampaignError("host_policy memory_bytes must be a positive byte count")
    cpu_affinity = measurement.get("cpu_affinity")
    cpu_topology = measurement.get("cpu_topology")
    if stable_oracle_protocol and "activation" in campaign and cpu_affinity is None:
        raise CampaignError(
            "stable Linux oracle timing requires a frozen CPU affinity"
        )
    if (
        service_qualified_oracle_protocol
        and "activation" in campaign
        and cpu_affinity is None
    ):
        raise CampaignError(
            "service-qualified oracle timing requires a frozen CPU affinity"
        )
    if len({cpu_affinity is None, cpu_topology is None, quiet_host is None}) != 1:
        raise CampaignError(
            "cpu_affinity, cpu_topology, and quiet_host must be declared together"
        )
    if cpu_affinity is not None:
        if (
            not paired_oracle_protocol
            or measurement.get("quiet_preflight") is not True
            or campaign.get("activation", {}).get("containment_profile")
            != "cgroup-supervised"
        ):
            raise CampaignError(
                "CPU-pinned measurement requires paired cgroup oracle measurement"
            )
        if (
            not isinstance(cpu_affinity, list)
            or not cpu_affinity
            or any(type(cpu) is not int for cpu in cpu_affinity)
            or any(cpu < 0 for cpu in cpu_affinity)
            or cpu_affinity != sorted(set(cpu_affinity))
            or cpu_affinity[-1] >= host_policy["logical_cpu_count"]
        ):
            raise CampaignError(
                "cpu_affinity must be a sorted unique non-empty host CPU list"
            )
        physical_count = host_policy["physical_cpu_count"]
        if physical_count is not None and len(cpu_affinity) > physical_count:
            raise CampaignError("cpu_affinity cannot exceed physical CPU count")
        if environment.get("RAYON_NUM_THREADS") != str(len(cpu_affinity)):
            raise CampaignError(
                "RAYON_NUM_THREADS must equal the frozen CPU affinity width"
            )
        if not isinstance(cpu_topology, list) or len(cpu_topology) != len(
            cpu_affinity
        ):
            raise CampaignError("cpu_topology must bind every affinity CPU")
        canonical_topology: list[dict[str, int]] = []
        physical_cores: set[tuple[int, int]] = set()
        for index, entry in enumerate(cpu_topology):
            if not isinstance(entry, dict) or set(entry) != {
                "cpu",
                "physical_package_id",
                "core_id",
            }:
                raise CampaignError("cpu_topology entries are invalid")
            if any(type(entry[key]) is not int or entry[key] < 0 for key in entry):
                raise CampaignError(
                    "cpu_topology identifiers must be non-negative integers"
                )
            if entry["cpu"] != cpu_affinity[index]:
                raise CampaignError("cpu_topology does not match cpu_affinity")
            physical_core = (entry["physical_package_id"], entry["core_id"])
            if physical_core in physical_cores:
                raise CampaignError("cpu_topology must select distinct physical cores")
            physical_cores.add(physical_core)
            canonical_topology.append(dict(entry))
        measurement["cpu_affinity"] = list(cpu_affinity)
        measurement["cpu_topology"] = canonical_topology
    if (
        host_policy["system"] == "Linux"
        and host_policy["machine"].lower() in {"x86_64", "amd64"}
        and "activation" not in campaign
    ):
        raise CampaignError("Linux x86 campaigns require an activation state")
    return campaign


def _safe_pattern(value: Any) -> bool:
    if not isinstance(value, str) or not value or "\0" in value or "\\" in value:
        return False
    path = PurePosixPath(value)
    return not path.is_absolute() and ".." not in path.parts and value != ".git" and not value.startswith(".git/")


def path_matches(path: str, pattern: str) -> bool:
    return fnmatch.fnmatchcase(path, pattern) or (
        pattern.startswith("**/") and fnmatch.fnmatchcase(path, pattern[3:])
    )


def classify_paths(paths: Iterable[str], campaign: dict[str, Any]) -> tuple[list[str], list[str]]:
    allowed_patterns = campaign["challenge"]["allowed_paths"]
    forbidden_patterns = campaign["challenge"]["forbidden_paths"]
    accepted: list[str] = []
    rejected: list[str] = []
    for path in sorted(set(paths)):
        if not _safe_pattern(path):
            rejected.append(path)
            continue
        is_forbidden = any(path_matches(path, pattern) for pattern in forbidden_patterns)
        is_allowed = any(path_matches(path, pattern) for pattern in allowed_patterns)
        (accepted if is_allowed and not is_forbidden else rejected).append(path)
    return accepted, rejected


def parts_touched(changed_paths: Iterable[str], campaign: dict[str, Any]) -> list[str]:
    # Descriptive only: which declared parts an attempt's retained paths fall in.
    # Admission stays with `classify_paths`, which never reads the parts index.
    parts = campaign["challenge"].get("parts") or []
    # Materialise once: the nested scan re-reads paths per part, so a one-shot
    # iterable would be exhausted by the first part and drop every later match.
    paths = tuple(changed_paths)
    return sorted({
        part["id"]
        for part in parts
        for path in paths
        if any(path_matches(path, pattern) for pattern in part["paths"])
    })


ORACLE_CRATE_NAME = "pvfast_oracle"
# Ceiling on retained raw oracle samples per attempt (defense in depth for
# future size growth); when exceeded, a bounded prefix is still retained and
# the truncation is recorded explicitly.
# The log-22 successor can retain 512 MiB of candidate output plus its bounded
# evaluator-owned input/reference corpus in one raw evidence artifact.
ORACLE_MAX_RAW_SAMPLE_BYTES = 640 * 1024 * 1024
ORACLE_MIN_RETAINED_SAMPLE_BYTES = 8 * 1024 * 1024


def stage_oracle_crate(
    worktree: Path, lab_root: Path, toolchain: str, *, cargo_home: Path
) -> Path:
    """Stage the evaluator-owned oracle crate into a candidate worktree.

    The crate is created before the content-identity snapshot so its bytes are
    bound into the identity the attempt is judged under; candidates cannot edit
    it without tripping EVALUATION_SOURCE_MUTATED.
    """
    try:
        home_metadata = cargo_home.lstat()
    except OSError as exc:
        raise InfrastructureError("oracle staging requires a private evaluator-owned Cargo home") from exc
    if (
        not stat.S_ISDIR(home_metadata.st_mode)
        or home_metadata.st_uid != os.geteuid()
        or stat.S_IMODE(home_metadata.st_mode) & 0o077
    ):
        raise InfrastructureError("oracle staging requires a private evaluator-owned Cargo home")
    crate = write_oracle_crate(worktree, lab_root)
    # Pin the dependency lock at staging so the oracle build writes nothing new
    # into the measured worktree (the content identity would otherwise trip).
    # Fixture campaigns may not carry the stwo dependency at all; lock pinning
    # applies only when the declared dependency path exists.
    if (worktree / "crates" / "stwo" / "Cargo.toml").is_file():
        lock = subprocess.run(
            [str(find_tool("cargo")), f"+{toolchain}", "generate-lockfile", "--offline"],
            cwd=crate, capture_output=True, text=True,
            env=clean_environment({"CARGO_HOME": str(cargo_home)}),
            timeout=300,
        )
        if lock.returncode != 0 or not (crate / "Cargo.lock").is_file():
            raise InfrastructureError(f"oracle lockfile generation failed: {lock.stderr[-300:]}")
    return crate


def write_oracle_crate(worktree: Path, lab_root: Path) -> Path:
    """Write the evaluator-owned oracle crate template into a worktree.

    Only the crate files are written; `stage_oracle_crate` adds the private
    lockfile step. Shared so the adversarial oracle harness builds exactly the
    crate the evaluator stages.
    """
    crate = worktree / ORACLE_CRATE_NAME
    bench_source = lab_root / "oracle" / "oracle_bench.rs"
    worker_source = lab_root / "oracle" / "oracle_worker.rs"
    if not bench_source.is_file() or not worker_source.is_file():
        raise InfrastructureError("evaluator oracle template is missing")
    (crate / "benches").mkdir(parents=True, exist_ok=True)
    (crate / "src" / "bin").mkdir(parents=True, exist_ok=True)
    (crate / "src" / "lib.rs").write_text("", encoding="utf-8")
    (crate / "Cargo.toml").write_text(
        "[package]\n"
        'name = "pvfast-oracle"\n'
        'version = "0.0.0"\n'
        "edition = \"2021\"\n\n"
        "[dependencies]\n"
        'stwo = { path = "../crates/stwo", features = ["prover", "parallel"] }\n'
        'libc = "=0.2.189"\n'
        'rayon = "=1.12.0"\n'
        'sha2 = "=0.10.9"\n'
        'criterion = "0.5"\n'
        'itertools = "0.12"\n\n'
        "[[bench]]\n"
        'name = "oracle"\n'
        "harness = false\n\n"
        "[[bin]]\n"
        'name = "oracle-worker"\n'
        'path = "src/bin/oracle_worker.rs"\n\n'
        # Standalone crate: the proving workspace manifest would otherwise reject
        # it as an undeclared member.
        "[workspace]\n",
        encoding="utf-8",
    )
    shutil.copyfile(bench_source, crate / "benches" / "oracle.rs")
    shutil.copyfile(worker_source, crate / "src" / "bin" / "oracle_worker.rs")
    return crate


def find_tool(name: str) -> Path:
    resolved = shutil.which(name)
    if not resolved:
        raise InfrastructureError(f"required tool not found: {name}")
    path = Path(resolved).absolute()
    if not path.is_file():
        raise InfrastructureError(f"tool is not a regular file: {path}")
    return path


def expand_command(command: Sequence[str], *, worktree: Path, target_dir: Path, lab_root: Path) -> list[str]:
    substitutions = {
        "{cargo}": str(find_tool("cargo")),
        "{python}": str(Path(os.path.realpath(os.sys.executable))),
        "{worktree}": str(worktree),
        "{target_dir}": str(target_dir),
        "{lab_root}": str(lab_root),
        # Where the side's oracle worker binary must exist after the campaign's
        # worker-build command runs (cargo's release output, or a mock in tests).
        "{oracle_worker}": str(Path(target_dir) / "release" / "oracle-worker"),
    }
    expanded: list[str] = []
    for token in command:
        value = token
        for key, replacement in substitutions.items():
            value = value.replace(key, replacement)
        if re.search(r"\{[a-z_]+\}", value) or "\0" in value:
            raise CampaignError(f"unknown command placeholder in {token!r}")
        expanded.append(value)
    return expanded


def worktree_content_identity(source: Path, commit: str) -> str:
    # Invariant: identity covers actual worktree entries and bytes, independent of Git index
    # flags and of filesystem enumeration order; a linked worktree's `.git` pointer file is
    # evaluator-owned metadata inside the identity, while a `.git` directory stays excluded.
    # Hashing is bounded by failing closed: an oversize file or an exhausted entry limit means
    # the tree cannot be byte-bound at all (a same-size content change to a size-summarized
    # file would otherwise be invisible), so the caller must classify the attempt instead of
    # silently weakening the identity.
    root = source.resolve(strict=True)
    entries: list[dict[str, Any]] = []
    total_bytes = 0
    for directory, directory_names, file_names in os.walk(root, topdown=True, followlinks=False):
        current = Path(directory)
        if current == root and ".git" in directory_names:
            directory_names.remove(".git")
        directory_names.sort()
        names = sorted(directory_names + file_names)
        for name in names:
            if len(entries) >= IDENTITY_MAX_ENTRIES:
                raise CampaignError(f"worktree exceeds the identity entry limit: {root}")
            path = current / name
            relative = path.relative_to(root).as_posix()
            metadata = path.lstat()
            mode = stat.S_IMODE(metadata.st_mode)
            if stat.S_ISREG(metadata.st_mode):
                if metadata.st_size > IDENTITY_MAX_FILE_BYTES:
                    raise CampaignError(
                        f"worktree file exceeds the identity size limit and cannot be byte-bound: {relative}"
                    )
                total_bytes += metadata.st_size
                if total_bytes > IDENTITY_MAX_TOTAL_BYTES:
                    raise CampaignError(f"worktree exceeds the identity total-size budget: {root}")
                entry = {"path": relative, "type": "file", "mode": mode, "sha256": sha256_file(path)}
            elif stat.S_ISDIR(metadata.st_mode):
                entry = {"path": relative, "type": "directory", "mode": mode}
            elif stat.S_ISLNK(metadata.st_mode):
                entry = {"path": relative, "type": "symlink", "mode": mode, "target": os.readlink(path)}
                if name in directory_names:
                    directory_names.remove(name)
            else:
                entry = {"path": relative, "type": "special", "mode": mode}
            entries.append(entry)
    return sha256_bytes(canonical_json_bytes({"base_commit": commit, "entries": entries}))


def tracked_source_content_identity(source: Path, commit: str) -> str:
    """Return a replayable identity for the tracked bytes used by a build.

    Unlike ``worktree_content_identity``, this deliberately excludes linked-
    worktree metadata and evaluator-generated untracked files. The former is
    path-dependent; the latter is bound by the runner identity and final worker
    digest. Every Git-tracked byte remains covered, including unstaged working-
    tree mutations after a patch was applied to the index.
    """
    root = source.resolve(strict=True)
    entries: list[dict[str, Any]] = []
    total_bytes = 0
    sparse_records = git(root, "ls-files", "-t", "-z").stdout.split("\0")
    sparse_state: dict[str, str] = {}
    for record in sparse_records:
        if not record:
            continue
        try:
            state, relative = record.split(" ", 1)
        except ValueError as exc:
            raise CampaignError("tracked source sparse index is malformed") from exc
        if state not in {"H", "S"} or not _safe_pattern(relative):
            raise CampaignError("tracked source sparse index is unsupported")
        sparse_state[relative] = state
    records = git(root, "ls-files", "--stage", "-z").stdout.split("\0")
    for record in records:
        if not record:
            continue
        try:
            header, relative = record.split("\t", 1)
            mode, _object_id, stage = header.split(" ", 2)
        except ValueError as exc:
            raise CampaignError("tracked source index is malformed") from exc
        if stage != "0" or not _safe_pattern(relative):
            raise CampaignError("tracked source contains an unsupported index entry")
        if len(entries) >= IDENTITY_MAX_ENTRIES:
            raise CampaignError(f"tracked source exceeds the identity entry limit: {root}")
        path = root / relative
        try:
            metadata = path.lstat()
        except FileNotFoundError as exc:
            # Invariant: only a Git-declared skip-worktree entry may be absent.
            # Its index object is immutable input to this checkout; every normal
            # tracked entry must remain materialized so unstaged bytes are bound.
            if sparse_state.get(relative) != "S" or not re.fullmatch(
                r"[0-9a-f]{40}|[0-9a-f]{64}", _object_id
            ):
                raise CampaignError(
                    f"tracked source entry is unavailable: {relative}"
                ) from exc
            if mode not in {"100644", "100755", "120000"}:
                raise CampaignError(
                    f"tracked source entry has an unsupported mode: {relative}"
                )
            size_result = subprocess.run(
                [
                    str(find_tool("git")), "-c", "core.hooksPath=/dev/null",
                    "-c", "core.fsmonitor=false", "-C", str(root),
                    "cat-file", "-s", _object_id,
                ],
                stdin=subprocess.DEVNULL,
                text=True,
                capture_output=True,
                env=clean_environment({}),
                timeout=30,
            )
            try:
                object_size = int(size_result.stdout.strip())
            except ValueError as size_exc:
                raise CampaignError(
                    f"tracked source sparse object size is invalid: {relative}"
                ) from size_exc
            if size_result.returncode != 0 or object_size < 0:
                raise CampaignError(
                    f"tracked source sparse object is unavailable: {relative}"
                )
            if object_size > IDENTITY_MAX_FILE_BYTES:
                raise CampaignError(
                    f"tracked source file exceeds the identity size limit: {relative}"
                )
            if total_bytes + object_size > IDENTITY_MAX_TOTAL_BYTES:
                raise CampaignError(
                    f"tracked source exceeds the identity total-size budget: {root}"
                )
            completed = subprocess.run(
                [
                    str(find_tool("git")), "-c", "core.hooksPath=/dev/null",
                    "-c", "core.fsmonitor=false", "-C", str(root),
                    "cat-file", "blob", _object_id,
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=clean_environment({}),
                timeout=30,
            )
            if completed.returncode != 0:
                raise CampaignError(
                    f"tracked source sparse object is unavailable: {relative}"
                )
            content = completed.stdout
            if len(content) != object_size:
                raise CampaignError(
                    f"tracked source sparse object size changed: {relative}"
                )
        except OSError as exc:
            raise CampaignError(f"tracked source entry is unavailable: {relative}") from exc
        else:
            if mode == "120000" and stat.S_ISLNK(metadata.st_mode):
                content = os.fsencode(os.readlink(path))
            elif mode in {"100644", "100755"} and stat.S_ISREG(metadata.st_mode):
                if metadata.st_size > IDENTITY_MAX_FILE_BYTES:
                    raise CampaignError(
                        f"tracked source file exceeds the identity size limit: {relative}"
                    )
                if total_bytes + metadata.st_size > IDENTITY_MAX_TOTAL_BYTES:
                    raise CampaignError(
                        f"tracked source exceeds the identity total-size budget: {root}"
                    )
                content = path.read_bytes()
            else:
                raise CampaignError(
                    f"tracked source entry has an unsupported mode: {relative}"
                )
        if len(content) > IDENTITY_MAX_FILE_BYTES:
            raise CampaignError(
                f"tracked source file exceeds the identity size limit: {relative}"
            )
        total_bytes += len(content)
        if total_bytes > IDENTITY_MAX_TOTAL_BYTES:
            raise CampaignError(f"tracked source exceeds the identity total-size budget: {root}")
        entries.append(
            {
                "mode": mode,
                "path": relative,
                "sha256": hashlib.sha256(content).hexdigest(),
            }
        )
    return sha256_bytes(
        canonical_json_bytes({"base_commit": commit, "entries": entries})
    )


def _darwin_waitid(idtype: int, pid: int, options: int) -> Any:
    """os.waitid() for macOS, where CPython does not expose it.

    Same contract as os.waitid: None while the child is running, a result
    object once it has exited (without reaping under WNOWAIT), and
    ChildProcessError once the child has been reaped.
    """
    import ctypes
    import ctypes.util

    libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
    info = ctypes.create_string_buffer(128)
    while libc.waitid(idtype, pid, info, options) != 0:
        code = ctypes.get_errno()
        if code == errno.EINTR:
            continue
        if code == errno.ECHILD:
            raise ChildProcessError(code, os.strerror(code))
        raise OSError(code, os.strerror(code))
    si_signo, _si_errno, si_code, si_pid, _si_uid, si_status = struct.unpack_from(
        "iiiiIi", info.raw
    )
    if si_pid == 0:
        return None
    return types.SimpleNamespace(
        si_pid=si_pid, si_uid=_si_uid, si_signo=si_signo, si_status=si_status, si_code=si_code
    )


# Linux exposes os.waitid; macOS only has the libc call.
_waitid = getattr(os, "waitid", _darwin_waitid)
P_PID = getattr(os, "P_PID", 1)
WEXITED = getattr(os, "WEXITED", 4)
WNOHANG = getattr(os, "WNOHANG", 1)
WNOWAIT = getattr(os, "WNOWAIT", 0x20)


def run_command(
    argv: Sequence[str],
    *,
    cwd: Path,
    env: dict[str, str],
    timeout_seconds: int,
    max_log_bytes: int,
    log_path: Path,
) -> CommandResult:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    start = time.monotonic()
    output = bytearray()
    output_exceeded = threading.Event()
    read_failed: list[BaseException] = []
    process = subprocess.Popen(
        list(argv),
        cwd=cwd,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    assert process.stdout is not None
    output_fd = process.stdout.fileno()
    os.set_blocking(output_fd, False)
    stop_reader = threading.Event()

    def reader() -> None:
        try:
            while not stop_reader.is_set():
                readable, _, _ = select.select([output_fd], [], [], 0.05)
                if not readable:
                    continue
                try:
                    chunk = os.read(output_fd, 65536)
                except BlockingIOError:
                    continue
                if not chunk:
                    return
                if len(output) + len(chunk) > max_log_bytes:
                    remaining = max(0, max_log_bytes - len(output))
                    output.extend(chunk[:remaining])
                    output_exceeded.set()
                    return
                output.extend(chunk)
        except BaseException as exc:  # pragma: no cover - defensive thread boundary
            read_failed.append(exc)

    thread = threading.Thread(target=reader, name="pvfast-output-reader", daemon=True)
    thread.start()
    timed_out = False
    inherited_stream_holder = False
    termination_permission_error: PermissionError | None = None

    def kill_anchored_process_group() -> None:
        nonlocal termination_permission_error
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            return
        except PermissionError as exc:
            # On macOS, killpg() may report EPERM when the direct child exits at
            # the timeout boundary. Inspect it without reaping so its PID/PGID
            # remains an identity anchor until process.wait() below.
            try:
                child_status = _waitid(P_PID, process.pid, WEXITED | WNOHANG | WNOWAIT)
            except ChildProcessError:
                termination_permission_error = exc
                return
            if child_status is not None:
                return
            termination_permission_error = exc
            # A live direct child is still safely identified by Popen. Stop it
            # individually so the evaluator can reap it and retain its log;
            # the failed group teardown remains an infrastructure failure.
            try:
                process.kill()
            except ProcessLookupError:
                pass
            except PermissionError as direct_exc:
                termination_permission_error = direct_exc

    deadline = start + timeout_seconds
    drain_deadline: float | None = None
    while True:
        if output_exceeded.is_set():
            kill_anchored_process_group()
            break
        try:
            child_status = _waitid(P_PID, process.pid, WEXITED | WNOHANG | WNOWAIT)
        except ChildProcessError as exc:
            raise InfrastructureError("command child lost before evaluator-owned reap") from exc
        if child_status is not None:
            if not thread.is_alive():
                break
            if drain_deadline is None:
                drain_deadline = time.monotonic() + 1.0
            elif time.monotonic() >= drain_deadline:
                # The direct child is an unreaped zombie and therefore still
                # anchors its process-group identity. Tear down inherited pipe
                # holders before releasing that anchor; never signal the pgid
                # after process.wait() reaps the child.
                inherited_stream_holder = True
                kill_anchored_process_group()
                break
        elif time.monotonic() >= deadline:
            # Observe child completion before enforcing the wall deadline. A
            # child that exited during the final polling interval succeeded;
            # it must not be killed or reported as a timeout.
            timed_out = True
            kill_anchored_process_group()
            break
        time.sleep(0.05)
    try:
        returncode = process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        returncode = process.wait()
    thread.join(timeout=1)
    stop_reader.set()
    thread.join(timeout=1)
    log_path.write_bytes(bytes(output))
    if thread.is_alive():
        raise InfrastructureError("output reader did not terminate")
    process.stdout.close()
    if read_failed:
        raise InfrastructureError(f"output reader failed: {read_failed[0]}")
    if termination_permission_error is not None:
        raise InfrastructureError(
            "command process-group teardown was denied while the child was alive"
        ) from termination_permission_error
    if inherited_stream_holder:
        raise InfrastructureError(
            "command exited while a descendant retained its output stream"
        )
    tail = bytes(output[-8192:]).decode("utf-8", errors="replace")
    return CommandResult(
        argv=list(argv),
        returncode=returncode,
        duration_seconds=round(time.monotonic() - start, 6),
        timed_out=timed_out,
        output_exceeded=output_exceeded.is_set(),
        log_path=str(log_path),
        output_tail=tail,
    )


def is_infrastructure_tool_failure(result: CommandResult) -> bool:
    return result.timed_out or result.output_exceeded or result.returncode < 0


def clean_environment(extra: dict[str, str]) -> dict[str, str]:
    keep = (
        "HOME", "PATH", "RUSTUP_HOME", "TMPDIR", "USER", "LOGNAME",
        "LANG", "LC_ALL", "TERM", "SDKROOT",
    )
    env = {key: os.environ[key] for key in keep if key in os.environ}
    env.update(extra)
    # Evaluator subprocesses must not inherit system- or user-level Git config.
    # These fixed overrides are applied after every caller-provided value.
    env.update(
        {
            "CARGO_NET_OFFLINE": "true",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_NOSYSTEM": "1",
            "PYTHONNOUSERSITE": "1",
        }
    )
    return env


def prepare_isolated_cargo_home(destination: Path, *, source: Path | None = None) -> None:
    destination.mkdir(mode=0o700, parents=True, exist_ok=False)
    source = (source or Path(os.environ.get("CARGO_HOME", str(Path.home() / ".cargo")))).expanduser()
    for cache_name in ("registry", "git"):
        cache = source / cache_name
        if cache.is_dir():
            (destination / cache_name).symlink_to(cache.resolve(), target_is_directory=True)


def executable_identity(path: Path, version: str) -> dict[str, str]:
    return {
        "path": str(path),
        "resolved_path": str(path.resolve()),
        "sha256": sha256_file(path),
        "version": version.strip(),
    }


def tool_identities_unchanged(tools: dict[str, Any]) -> bool:
    # Invariant: every evaluator tool still has the exact bytes recorded before execution.
    try:
        return all(
            Path(identity["path"]).is_file()
            and sha256_file(Path(identity["path"])) == identity["sha256"]
            for identity in tools.values()
        )
    except (KeyError, OSError, TypeError):
        return False


def reset_target_directory(path: Path) -> None:
    if path.is_symlink():
        path.unlink()
    elif path.exists():
        shutil.rmtree(path)
    path.mkdir(mode=0o700, parents=True, exist_ok=False)


@contextlib.contextmanager
def _candidate_execution_workspace(fixed_path: Path | None) -> Iterator[Path]:
    """Provide a random ordinary workspace or one closed calibration path.

    Invariant: a fixed workspace is an absolute direct child of a directory
    owned by the evaluator principal and not writable by group or other. It is
    created exclusively with mode 0700, held by descriptor for its complete
    lifetime, and removed only if its device and inode still match the object
    created here. Ordinary candidate workspaces remain randomized.
    """
    if fixed_path is None:
        with tempfile.TemporaryDirectory(prefix="pvfast-lab-") as temporary:
            yield Path(temporary)
        return

    if not fixed_path.is_absolute() or fixed_path.name in {"", ".", ".."}:
        raise InfrastructureError("calibration workspace parent is invalid")
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
    try:
        parent_fd = os.open(fixed_path.parent, directory_flags)
    except OSError as exc:
        raise InfrastructureError("calibration workspace parent is invalid") from exc
    try:
        parent_metadata = os.fstat(parent_fd)
        if (
            not stat.S_ISDIR(parent_metadata.st_mode)
            or parent_metadata.st_uid != os.geteuid()
            or stat.S_IMODE(parent_metadata.st_mode) & 0o022
        ):
            os.close(parent_fd)
            raise InfrastructureError(
                "calibration workspace parent is not evaluator-owned"
            )
        os.mkdir(fixed_path.name, mode=0o700, dir_fd=parent_fd)
    except FileExistsError as exc:
        os.close(parent_fd)
        raise InfrastructureError(
            "calibration workspace is already present"
        ) from exc
    except OSError as exc:
        os.close(parent_fd)
        raise InfrastructureError("calibration workspace is unavailable") from exc
    try:
        workspace_fd = os.open(fixed_path.name, directory_flags, dir_fd=parent_fd)
    except OSError as exc:
        try:
            shutil.rmtree(fixed_path.name, dir_fd=parent_fd)
        finally:
            os.close(parent_fd)
        raise InfrastructureError("calibration workspace is unavailable") from exc
    try:
        metadata = os.fstat(workspace_fd)
        if (
            not stat.S_ISDIR(metadata.st_mode)
            or metadata.st_uid != os.geteuid()
            or stat.S_IMODE(metadata.st_mode) & 0o077
        ):
            raise InfrastructureError("calibration workspace is not private")
        yield fixed_path
    finally:
        try:
            observed = os.stat(
                fixed_path.name, dir_fd=parent_fd, follow_symlinks=False
            )
        except OSError as exc:
            os.close(workspace_fd)
            os.close(parent_fd)
            raise InfrastructureError(
                "calibration workspace identity changed"
            ) from exc
        anchored = os.fstat(workspace_fd)
        if (observed.st_dev, observed.st_ino) != (
            anchored.st_dev,
            anchored.st_ino,
        ):
            os.close(workspace_fd)
            os.close(parent_fd)
            raise InfrastructureError("calibration workspace identity changed")
        try:
            shutil.rmtree(fixed_path.name, dir_fd=parent_fd)
        except OSError as exc:
            os.close(workspace_fd)
            os.close(parent_fd)
            raise InfrastructureError("calibration workspace cleanup failed") from exc
        os.close(workspace_fd)
        os.close(parent_fd)


def selected_rustc_identity(toolchain: str, env: dict[str, str]) -> tuple[Path, dict[str, str]]:
    rustup = find_tool("rustup")
    selected = subprocess.run(
        [str(rustup), "which", "--toolchain", toolchain, "rustc"],
        check=True,
        text=True,
        capture_output=True,
        timeout=30,
        env=env,
    )
    rustc = Path(selected.stdout.strip()).absolute()
    if not rustc.is_file():
        raise InfrastructureError("selected rustc is not a regular file")
    version = subprocess.run(
        [str(rustc), "--version", "--verbose"],
        check=True,
        text=True,
        capture_output=True,
        timeout=30,
        env=env,
    ).stdout
    return rustc, executable_identity(rustc, version)


def selected_cargo_identity(toolchain: str, env: dict[str, str]) -> tuple[Path, dict[str, str]]:
    rustup = find_tool("rustup")
    selected = subprocess.run(
        [str(rustup), "which", "--toolchain", toolchain, "cargo"],
        check=True,
        text=True,
        capture_output=True,
        timeout=30,
        env=env,
    )
    cargo = Path(selected.stdout.strip()).absolute()
    if not cargo.is_file():
        raise InfrastructureError("selected cargo is not a regular file")
    version = subprocess.run(
        [str(cargo), "--version", "--verbose"],
        check=True,
        text=True,
        capture_output=True,
        timeout=30,
        env=env,
    ).stdout
    return cargo, executable_identity(cargo, version)


def git(source: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    # Repository-local hooks and filesystem monitors never participate in
    # evaluator Git operations, including creation of pinned worktrees.
    command = [
        str(find_tool("git")),
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.fsmonitor=false",
        "-C",
        str(source),
        *args,
    ]
    return subprocess.run(command, check=check, text=True, capture_output=True, env=clean_environment({}))


def _normalize_repository_url(url: str) -> str:
    normalized = url.strip()
    if normalized.startswith("git@github.com:"):
        normalized = "https://github.com/" + normalized.removeprefix("git@github.com:")
    return normalized.removesuffix(".git").removesuffix("/")


def verify_source(source: Path, commit: str, repository: str) -> None:
    if not source.is_dir():
        raise InfrastructureError(f"source is not a directory: {source}")
    result = git(source, "cat-file", "-e", f"{commit}^{{commit}}", check=False)
    if result.returncode != 0:
        raise InfrastructureError(f"pinned commit is unavailable in source: {commit}")
    actual = git(source, "rev-parse", f"{commit}^{{commit}}").stdout.strip()
    if actual != commit:
        raise InfrastructureError(f"commit identity mismatch: expected {commit}, got {actual}")
    remote = git(source, "remote", "get-url", "origin", check=False)
    if remote.returncode != 0:
        raise InfrastructureError("source repository has no origin remote")
    if _normalize_repository_url(remote.stdout) != _normalize_repository_url(repository):
        raise InfrastructureError(
            f"source origin mismatch: expected {repository}, got {remote.stdout.strip()}"
        )


@contextlib.contextmanager
def pinned_profile_worktree(
    source: Path, campaign: dict[str, Any], destination: Path
) -> Iterator[Path]:
    commit = campaign["upstream"]["commit"]
    verify_source(source, commit, campaign["upstream"]["repository"])
    git(source, "worktree", "add", "--detach", str(destination), commit)
    try:
        if git(destination, "rev-parse", "HEAD").stdout.strip() != commit:
            raise InfrastructureError("profile worktree HEAD does not match the pinned commit")
        if git(destination, "rev-parse", "HEAD^{tree}").stdout.strip() != campaign["upstream"]["tree"]:
            raise InfrastructureError("profile worktree tree does not match the campaign")
        if git(destination, "status", "--porcelain=v1", "--untracked-files=all").stdout:
            raise InfrastructureError("fresh profile worktree is unexpectedly dirty")
        yield destination
    finally:
        git(source, "worktree", "remove", "--force", str(destination), check=False)


def changed_paths(worktree: Path, commit: str) -> list[str]:
    result = git(worktree, "diff", "--name-only", "--no-renames", commit, "--")
    return [line for line in result.stdout.splitlines() if line]


def _strip_rust_noncode(line: str, state: dict[str, Any]) -> str:
    """Remove comments and string/char literal bodies so brace counting is structural.

    Tracks normal and raw strings across lines; unterminated input fails closed by
    yielding no closing braces for the remainder.
    """
    out: list[str] = []
    index = 0
    while index < len(line):
        mode = state.get("mode")
        if mode == "line_comment":
            break
        if mode == "raw":
            hashes = state.get("hashes", 1)
            closer = '"' + "#" * hashes
            found = line.find(closer, index)
            if found == -1:
                return "".join(out)
            index = found + len(closer)
            state["mode"] = "code"
            continue
        if mode == "string":
            quote = '"'
            escape = state.get("escape", False)
            while index < len(line):
                char = line[index]
                index += 1
                if escape:
                    escape = False
                    continue
                if char == "\\":
                    escape = True
                    continue
                if char == quote:
                    state["mode"] = "code"
                    break
            # splitlines removes the newline, which consumes any trailing escape.
            state["escape"] = False
            out.append(quote)
            continue
        if mode == "block_comment":
            depth = int(state.get("block_depth", 1))
            while index < len(line):
                two = line[index:index + 2]
                if two == "/*":
                    depth += 1
                    index += 2
                elif two == "*/":
                    depth -= 1
                    index += 2
                    if depth == 0:
                        state["mode"] = "code"
                        state.pop("block_depth", None)
                        break
                else:
                    index += 1
            if depth:
                state["block_depth"] = depth
                return "".join(out)
            continue
        # code mode
        two = line[index:index + 2]
        if two == "//":
            state["mode"] = "line_comment"
            break
        if two == "/*":
            out.append(" ")
            state["mode"] = "block_comment"
            state["block_depth"] = 1
            index += 2
            continue
        if line[index] == "r" and index + 1 < len(line) and line[index + 1] in ('"', "#"):
            hashes = 0
            cursor = index + 1
            while cursor < len(line) and line[cursor] == "#":
                hashes += 1
                cursor += 1
            if cursor < len(line) and line[cursor] == '"':
                state["mode"] = "raw"
                state["hashes"] = hashes
                index = cursor + 1
                continue
        if line[index] == '"':
            state["mode"] = "string"
            state["escape"] = False
            index += 1
            continue
        char_match = re.match(
            r"'(?:[^'\\\r\n]|\\(?:[nrt0\\'\"]|x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]{1,6}\}))'",
            line[index:],
        )
        if char_match:
            out.append("''")
            index += len(char_match.group(0))
            continue
        out.append(line[index])
        index += 1
    if state.get("mode") == "line_comment":
        state["mode"] = "code"
    return "".join(out)


UNSAFE_TOKEN_RE = re.compile(r"unsafe|target_feature\s*\(")


def _executable_token_matches(code: str) -> list[re.Match[str]]:
    matches = []
    for match in UNSAFE_TOKEN_RE.finditer(code):
        if match.group(0) == "unsafe":
            if code[max(0, match.start() - 2):match.start()] == "r#":
                continue
            # Appending to an ASCII starter tests XID_Continue, including marks.
            neighbors = code[max(0, match.start() - 1):match.start()] + code[match.end():match.end() + 1]
            if any(character not in "\u200c\u200d" and ("a" + character).isidentifier()
                   for character in neighbors):
                continue
        matches.append(match)
    return matches


def _count_unsafe_additions(worktree: Path, path: str, base: str) -> int:
    """Count unsafe-signalling tokens in code (comments/strings stripped) minus the base.

    The gate counts identifier-delimited keywords rather than arbitrary
    substrings: any `unsafe` keyword or `target_feature(` in executable Rust
    counts, so newline trivia, cfg_attr indirection, and comment obfuscation
    cannot hide an addition. Deletions offset additions (removing an unsafe
    block lowers the count), and a deleted file trivially returns zero.
    """
    blob = git(worktree, "show", f"{base}:{path}", check=False)
    base_text = blob.stdout if blob.returncode == 0 else ""
    current_path = worktree / path
    current_text = current_path.read_text(encoding="utf-8", errors="replace") if current_path.is_file() else ""
    stripped_state: dict = {"mode": "code"}
    stripped = [_strip_rust_noncode(line, stripped_state) for line in current_text.split("\n")]
    stripped_state_base: dict = {"mode": "code"}
    stripped_base = [_strip_rust_noncode(line, stripped_state_base) for line in base_text.split("\n")]
    return len(_executable_token_matches("\n".join(stripped))) - len(
        _executable_token_matches("\n".join(stripped_base))
    )


class InFileOracleEditError(CampaignError):
    """A candidate edit overlaps the in-file test oracle (edit-surface violation)."""


def _has_inner_test_gate(text: str) -> bool:
    state: dict[str, Any] = {"mode": "code"}
    code = "\n".join(_strip_rust_noncode(line, state) for line in text.split("\n"))
    return re.search(r"#\s*!\s*\[\s*(?:r#)?(?:cfg|cfg_attr)\s*\(", code) is not None


def _cfg_test_attribute_prefixes(text: str, expected_count: int | None = None) -> list[str] | None:
    state: dict[str, Any] = {"mode": "code"}
    code = "\n".join(_strip_rust_noncode(line, state) for line in text.split("\n"))
    # Refuse changed marker counts before walking and copying attached chains.
    if expected_count is not None and code.count("#[cfg(test)]") != expected_count:
        return None
    prefixes: list[str] = []
    for marker in re.finditer(re.escape("#[cfg(test)]"), code):
        end = marker.start()
        start = end
        # Outer attributes remain attached across whitespace and comments.
        while True:
            cursor = start - 1
            while cursor >= 0 and code[cursor].isspace():
                cursor -= 1
            if cursor < 0 or code[cursor] != "]":
                break
            depth = 1
            cursor -= 1
            while cursor >= 0 and depth:
                depth += (code[cursor] == "]") - (code[cursor] == "[")
                cursor -= 1
            while cursor >= 0 and code[cursor].isspace():
                cursor -= 1
            if depth or cursor < 0 or code[cursor] != "#":
                break
            start = cursor
        prefixes.append(re.sub(r"\s+", "", code[start:end]))
    return prefixes


def _cfg_test_regions(worktree: Path, path: str, base: str) -> list[tuple[int, int]]:
    """Base-file line ranges (1-based, inclusive) of #[cfg(test)] regions.

    Braces are counted only in code (comments and literals are stripped), and any
    unterminated construct extends the region to end-of-file: the gate fails
    closed on ambiguity.
    """
    exists = git(worktree, "cat-file", "-e", f"{base}:{path}", check=False)
    if exists.returncode != 0:
        blob = git(worktree, "show", f"{base}:{path}", check=False)
        if blob.returncode != 0:
            raise InfrastructureError(
                f"cannot inspect the base blob of an existing changed path: {path}"
            )
        return []
    blob = git(worktree, "show", f"{base}:{path}")
    lines = blob.stdout.split("\n")
    stripped: list[str] = []
    state: dict[str, Any] = {"mode": "code"}
    for line in lines:
        stripped.append(_strip_rust_noncode(line, state))
    regions: list[tuple[int, int]] = []
    index = 0
    while index < len(lines):
        if "#[cfg(test)]" in stripped[index]:
            seek = index + 1
            while seek < len(stripped) and "{" not in stripped[seek]:
                seek += 1
            if seek >= len(stripped):
                regions.append((index + 1, len(lines)))
                break
            depth = 0
            closed = False
            for cursor in range(seek, len(stripped)):
                depth += stripped[cursor].count("{") - stripped[cursor].count("}")
                if depth <= 0:
                    regions.append((index + 1, cursor + 1))
                    index = cursor + 1
                    closed = True
                    break
            if not closed:
                regions.append((index + 1, len(lines)))
                break
            continue
        index += 1
    if state.get("mode") not in ("code", None):
        if regions:
            regions[-1] = (regions[-1][0], len(lines))
    return regions


def _staged_hunk_ranges(worktree: Path, path: str, base: str) -> list[tuple[int, int]]:
    """Base-file line ranges touched by the staged patch for one path.

    Replacement and deletion hunks map by their base-side range; pure insertions
    map to the touching base interval around the insertion point. Both fail
    closed: an edit at a region boundary is treated as overlapping.
    """
    diff = git(worktree, "diff", "--cached", "--unified=0", base, "--", path)
    ranges: list[tuple[int, int]] = []
    for line in diff.stdout.split("\n"):
        match = re.fullmatch(r"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@.*", line)
        if match:
            start = int(match.group(1))
            count = int(match.group(2) or "1")
            if count:
                ranges.append((start, start + count - 1))
            else:
                anchor = max(start - 1, 1)
                ranges.append((anchor, start))
    return ranges


def validate_changed_files(worktree: Path, paths: Sequence[str], base: str = "") -> None:
    stage = git(worktree, "ls-files", "--stage", "--", *paths).stdout.splitlines() if paths else []
    modes = {line.split(maxsplit=1)[1].split("\t", 1)[1]: line.split(maxsplit=1)[0] for line in stage}
    for path in paths:
        if modes.get(path) == "160000":
            raise CampaignError(f"submodule changes are forbidden: {path}")
        absolute = worktree / path
        if absolute.is_symlink() or (absolute.exists() and not absolute.is_file()):
            raise CampaignError(f"changed path must be a regular file: {path}")
    if not base:
        return
    # Invariant: the in-file test oracle is evaluator-owned. A candidate whose
    # declared edit surface contains #[cfg(test)] regions may edit production
    # code there, never the oracle that judges it.
    # Invariant: candidates cannot add unsafe code or CPU-feature assumptions
    # beyond what the pinned baseline already carries (internal issue #80).
    for path in paths:
        if _count_unsafe_additions(worktree, path, base) > 0:
            raise InFileOracleEditError(
                f"candidate adds unsafe code or CPU-feature assumptions beyond the baseline: {path}"
            )
    for path in paths:
        regions = _cfg_test_regions(worktree, path, base)
        if regions:
            base_text = git(worktree, "show", f"{base}:{path}").stdout
            current_text = (worktree / path).read_text(encoding="utf-8")
            if _has_inner_test_gate(current_text):
                raise InFileOracleEditError(
                    f"candidate inner attributes can disable the in-file test oracle: {path}"
                )
            base_prefixes = _cfg_test_attribute_prefixes(base_text)
            assert base_prefixes is not None
            if base_prefixes != _cfg_test_attribute_prefixes(current_text, len(base_prefixes)):
                raise InFileOracleEditError(
                    f"candidate changes attributes attached to the in-file test oracle: {path}"
                )
        for start, end in _staged_hunk_ranges(worktree, path, base):
            if any(start <= region_end and end >= region_start for region_start, region_end in regions):
                raise InFileOracleEditError(
                    f"candidate edits overlap the in-file test oracle (#[cfg(test)] region): {path}"
                )


def parse_metric(output: str) -> tuple[str, float]:
    matches = [line.removeprefix("PVFAST_METRIC=") for line in output.splitlines() if line.startswith("PVFAST_METRIC=")]
    if len(matches) != 1:
        raise InfrastructureError(f"benchmark must emit exactly one PVFAST_METRIC line, got {len(matches)}")
    try:
        payload = json.loads(matches[0])
        if set(payload) != {"metric", "unit", "value"}:
            raise ValueError("metric payload keys mismatch")
        if not _is_finite_number(payload["value"]):
            raise ValueError("metric value must be a JSON number")
        value = float(payload["value"])
        if payload["unit"] != "ns" or value <= 0:
            raise ValueError("metric must be finite positive nanoseconds")
        return str(payload["metric"]), value
    except (TypeError, ValueError, json.JSONDecodeError) as exc:
        raise InfrastructureError(f"invalid benchmark metric: {exc}") from exc


def relative_mad(values: Sequence[float]) -> float:
    median = statistics.median(values)
    if median <= 0:
        raise InfrastructureError("measurement median must be positive")
    return statistics.median(abs(value - median) for value in values) / median


def _is_finite_number(value: Any) -> bool:
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        return False
    try:
        return math.isfinite(value)
    except OverflowError:
        return False


def host_facts() -> dict[str, Any]:
    return {
        "platform": platform.platform(),
        "python": platform.python_version(),
        **current_host_policy(),
    }


def _host_value(command: Sequence[str]) -> str:
    try:
        completed = subprocess.run(
            list(command), check=True, text=True, capture_output=True, timeout=5
        )
        return completed.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def _positive_int_value(command: Sequence[str]) -> int | None:
    value = _host_value(command)
    try:
        parsed = int(value)
    except ValueError:
        return None
    return parsed if parsed > 0 else None


def _darwin_cpu_features() -> str:
    try:
        listing = subprocess.run(
            ["sysctl", "-a"], check=True, text=True, capture_output=True, timeout=10
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return "unknown"
    enabled = sorted(
        line.split(":", 1)[0].strip()
        for line in listing.splitlines()
        if line.startswith("hw.optional.") and line.split(":", 1)[-1].strip() == "1"
    )
    return " ".join(enabled) if enabled else "unknown"


def _linux_cpu_features() -> str:
    try:
        for line in Path("/proc/cpuinfo").read_text(encoding="utf-8", errors="replace").splitlines():
            if ":" in line:
                key, value = line.split(":", 1)
                if key.strip() in ("flags", "Features") and value.strip():
                    return " ".join(sorted(value.split()))
    except OSError:
        pass
    return "unknown"


def _physical_cpu_count_from_linux_cpuinfo(cpuinfo: str) -> int | None:
    cores: set[tuple[str, str]] = set()
    for processor in re.split(r"\n\s*\n", cpuinfo.strip()):
        fields: dict[str, str] = {}
        for line in processor.splitlines():
            if ":" in line:
                key, value = line.split(":", 1)
                fields[key.strip()] = value.strip()
        core_id = fields.get("core id")
        if core_id is not None:
            cores.add((fields.get("physical id", "0"), core_id))
    return len(cores) or None


def _linux_physical_cpu_count() -> int | None:
    try:
        cpuinfo = Path("/proc/cpuinfo").read_text(encoding="utf-8", errors="replace")
        return _physical_cpu_count_from_linux_cpuinfo(cpuinfo)
    except OSError:
        return None


def _effective_memory_bytes(
    host_total: int | None, cgroup_limits: Iterable[int | None]
) -> int | None:
    values = [value for value in (host_total, *cgroup_limits) if value is not None and value > 0]
    return min(values) if values else None


def _cgroup_memory_limit_paths(memberships: Iterable[str]) -> list[Path]:
    """Return each visible memory limit from the current cgroup to its root."""
    candidates: list[Path] = []
    for membership in memberships:
        parts = membership.split(":", 2)
        if len(parts) != 3:
            continue
        hierarchy, controllers, raw_path = parts
        relative = PurePosixPath(raw_path.lstrip("/"))
        if relative.is_absolute() or ".." in relative.parts:
            continue
        if hierarchy == "0" and controllers == "":
            root = Path("/sys/fs/cgroup")
            filename = "memory.max"
        elif "memory" in controllers.split(","):
            root = Path("/sys/fs/cgroup/memory")
            filename = "memory.limit_in_bytes"
        else:
            continue
        path_parts = tuple(part for part in relative.parts if part not in {"", "."})
        for depth in range(len(path_parts), -1, -1):
            candidates.append(root.joinpath(*path_parts[:depth], filename))
    return list(dict.fromkeys(candidates))


def _linux_cgroup_memory_limits() -> list[int]:
    try:
        memberships = Path("/proc/self/cgroup").read_text(
            encoding="utf-8", errors="replace"
        ).splitlines()
    except OSError:
        return []
    limits: list[int] = []
    for candidate in _cgroup_memory_limit_paths(memberships):
        try:
            value = candidate.read_text(encoding="ascii", errors="strict").strip()
            if value != "max":
                parsed = int(value)
                if parsed > 0:
                    limits.append(parsed)
        except (OSError, UnicodeError, ValueError):
            continue
    return limits


def _linux_memory_bytes() -> int | None:
    host_total: int | None = None
    try:
        for line in Path("/proc/meminfo").read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("MemTotal:"):
                host_total = int(line.split()[1]) * 1024
                break
    except (OSError, ValueError, IndexError):
        pass
    return _effective_memory_bytes(host_total, _linux_cgroup_memory_limits())


def _sysconf_memory_bytes() -> int | None:
    try:
        pages = os.sysconf("SC_PHYS_PAGES")
        page_size = os.sysconf("SC_PAGE_SIZE")
    except (OSError, ValueError, AttributeError):
        return None
    if isinstance(pages, int) and isinstance(page_size, int) and pages > 0 and page_size > 0:
        return pages * page_size
    return None


def _power_policy() -> str:
    if platform.system() == "Darwin":
        try:
            settings = subprocess.run(
                ["pmset", "-g"], check=True, text=True, capture_output=True, timeout=10
            ).stdout
        except (OSError, subprocess.SubprocessError):
            return "unknown"
        for line in settings.splitlines():
            parts = line.split()
            if "lowpowermode" in parts and len(parts) >= 2:
                return f"lowpowermode={parts[-1]}"
        return "lowpowermode=unreported"
    try:
        governor_bytes = Path(
            "/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor"
        ).read_bytes()
    except FileNotFoundError:
        return "cpufreq=not-exposed"
    except OSError:
        return "unknown"
    try:
        governor = governor_bytes.removesuffix(b"\n").decode("ascii")
    except UnicodeDecodeError:
        return "unknown"
    if re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", governor) is None:
        return "unknown"
    return f"cpufreq={governor}"


def current_host_policy() -> dict[str, Any]:
    system = platform.system()
    cpu_model = "unknown"
    host_model = "unknown"
    physical_cpu_count: int | None = None
    memory_bytes: int | None = None
    cpu_features = "unknown"
    if system == "Darwin":
        cpu_model = _host_value(("sysctl", "-n", "machdep.cpu.brand_string"))
        host_model = _host_value(("sysctl", "-n", "hw.model"))
        physical_cpu_count = _positive_int_value(("sysctl", "-n", "hw.physicalcpu"))
        memory_bytes = _positive_int_value(("sysctl", "-n", "hw.memsize")) or _sysconf_memory_bytes()
        cpu_features = _darwin_cpu_features()
    elif system == "Linux":
        try:
            fields: dict[str, str] = {}
            for line in Path("/proc/cpuinfo").read_text(encoding="utf-8", errors="replace").splitlines():
                if ":" in line:
                    key, value = line.split(":", 1)
                    fields.setdefault(key.strip(), value.strip())
            cpu_model = fields.get("model name", fields.get("Hardware", "unknown"))
        except OSError:
            pass
        try:
            host_model = Path("/sys/devices/virtual/dmi/id/product_name").read_text(
                encoding="utf-8", errors="replace"
            ).strip()
        except OSError:
            host_model = "unknown"
        physical_cpu_count = _linux_physical_cpu_count()
        memory_bytes = _linux_memory_bytes() or _sysconf_memory_bytes()
        cpu_features = _linux_cpu_features()
    return {
        "system": system or "unknown",
        "machine": platform.machine() or "unknown",
        "cpu_model": cpu_model or "unknown",
        "host_model": host_model or "unknown",
        "logical_cpu_count": os.cpu_count() or 1,
        "kernel_version": platform.release() or "unknown",
        "physical_cpu_count": physical_cpu_count,
        "memory_bytes": memory_bytes,
        "cpu_features": cpu_features or "unknown",
        "power_policy": _power_policy(),
    }


def _linux_cpu_topology_from_sysfs(
    sysfs_root: Path, cpus: Sequence[int]
) -> list[dict[str, int]]:
    """Read canonical package/core identities for an explicit logical CPU set."""
    topology: list[dict[str, int]] = []
    if not cpus or any(type(cpu) is not int or cpu < 0 for cpu in cpus):
        raise InfrastructureError("Linux CPU topology request is invalid")
    for cpu in cpus:
        directory = sysfs_root / f"cpu{cpu}" / "topology"
        try:
            package_text = (directory / "physical_package_id").read_text(
                encoding="ascii"
            ).strip()
            core_text = (directory / "core_id").read_text(
                encoding="ascii"
            ).strip()
            if not package_text.isdecimal() or not core_text.isdecimal():
                raise ValueError
            package_id = int(package_text)
            core_id = int(core_text)
        except (OSError, UnicodeError, ValueError) as exc:
            raise InfrastructureError("Linux CPU topology is incomplete") from exc
        topology.append(
            {
                "cpu": cpu,
                "physical_package_id": package_id,
                "core_id": core_id,
            }
        )
    return topology


def require_campaign_host(campaign: dict[str, Any]) -> None:
    expected = campaign["measurement"]["host_policy"]
    actual = current_host_policy()
    if actual != expected:
        raise InfrastructureError(
            f"host does not match campaign policy: expected={expected}, actual={actual}"
        )
    expected_topology = campaign["measurement"].get("cpu_topology")
    if expected_topology is not None:
        if platform.system() != "Linux" or not hasattr(os, "sched_getaffinity"):
            raise InfrastructureError("Linux CPU topology is unavailable")
        affinity = campaign["measurement"]["cpu_affinity"]
        if not set(affinity).issubset(os.sched_getaffinity(0)):
            raise InfrastructureError("frozen CPU affinity is unavailable on this host")
        actual_topology = _linux_cpu_topology_from_sysfs(
            Path("/sys/devices/system/cpu"), affinity
        )
        if actual_topology != expected_topology:
            raise InfrastructureError(
                "host CPU topology does not match the frozen campaign"
            )


def _require_campaign_execution_ready(campaign: dict[str, Any]) -> None:
    """Refuse host-bound timing templates until their runtime is frozen."""
    protocol = campaign.get("oracle_protocol", {})
    if (
        protocol.get("timing_mode") in STABLE_ORACLE_TIMING_MODES
        and campaign["measurement"].get("cpu_affinity") is None
    ):
        raise CampaignError(
            "stable oracle template must be frozen with CPU affinity before execution"
        )


def result_digest(result: dict[str, Any]) -> str:
    material = dict(result)
    material.pop("record_digest", None)
    return sha256_bytes(canonical_json_bytes(material))


def _validate_executable_identity(identity: Any, context: str) -> None:
    if not isinstance(identity, dict) or set(identity) != {
        "path", "resolved_path", "sha256", "version",
    }:
        raise CampaignError(f"invalid {context} identity")
    if (
        not Path(str(identity["path"])).is_absolute()
        or not Path(str(identity["resolved_path"])).is_absolute()
        or not re.fullmatch(r"[0-9a-f]{64}", str(identity["sha256"]))
        or not isinstance(identity["version"], str)
        or not identity["version"].strip()
    ):
        raise CampaignError(f"invalid {context} identity")


def _validate_attempt_tools(tools: Any) -> None:
    # Invariant: measured attempts identify the selected and invoked build tools exactly.
    if not isinstance(tools, dict) or set(tools) != {
        "cargo",
        "cargo_proxy",
        "git",
        "python",
        "rustc",
    }:
        raise CampaignError("measured attempt tool set mismatch")
    for name, identity in tools.items():
        _validate_executable_identity(identity, name)


def reason_code_allowed(status: str, reason: Any) -> bool:
    # Invariant: the terminal status alone selects which reason codes may accompany a record.
    if not isinstance(reason, str) or REASON_CODE_TOKEN_RE.fullmatch(reason) is None:
        return False
    if reason in FORBIDDEN_REASON_CODES:
        return False
    if status == "RESEARCH_CANDIDATE":
        return reason in RESEARCH_CANDIDATE_REASONS
    if status == "VALID_NOT_FASTER":
        return reason in VALID_NOT_FASTER_REASONS
    if status == "REJECTED":
        return reason in REJECTED_STATIC_REASONS or reason in REJECTED_CHECK_GROUP_REASONS
    return reason in INFRASTRUCTURE_FAILED_REASONS


def validate_result(result: Any) -> dict[str, Any]:
    # Invariant: retained result chronology is canonical UTC RFC3339 before
    # identity, evidence, or site-export logic can consume the record.
    if not isinstance(result, dict):
        raise CampaignError("result must be an object")
    required = {
        "schema_version", "attempt_id", "created_at", "campaign_id", "campaign_digest",
        "candidate_id", "agent_id", "agent_model", "patch_digest", "status", "reason_code",
        "evidence_class", "changed_paths", "gates", "measurement", "provenance", "host",
        "tools", "runner", "artifacts", "record_digest",
    }
    if result.get("schema_version") == RESULT_SCHEMA_VERSION:
        required = required | {"edit_policy_version", "edit_policy_digest"}
    _require_keys(result, required, "result")
    if result["schema_version"] not in {5, RESULT_SCHEMA_VERSION}:
        raise CampaignError("unsupported result schema")
    if result["schema_version"] == RESULT_SCHEMA_VERSION:
        if not SAFE_ID_RE.fullmatch(str(result.get("edit_policy_version", ""))):
            raise CampaignError("result must bind its edit-policy version")
        if not re.fullmatch(r"[0-9a-f]{64}", str(result.get("edit_policy_digest", ""))):
            raise CampaignError("result must bind its edit-policy digest")
    _latest_utc_timestamp([result["created_at"]])
    try:
        uuid.UUID(str(result["attempt_id"]))
    except ValueError as exc:
        raise CampaignError("invalid attempt_id") from exc
    if not re.fullmatch(r"[0-9a-f]{64}", str(result["campaign_digest"])):
        raise CampaignError("invalid campaign digest")
    if result["status"] not in ALLOWED_STATUSES:
        raise CampaignError("invalid result status")
    if not reason_code_allowed(result["status"], result["reason_code"]):
        raise CampaignError("invalid result reason code for its status")
    if result["evidence_class"] not in ALLOWED_EVIDENCE_CLASSES:
        raise CampaignError("invalid evidence class")
    if result["evidence_class"] == "DEMONSTRATION_FIXTURE" and result["status"] == "RESEARCH_CANDIDATE":
        raise CampaignError("a demonstration fixture cannot be a research candidate")
    carries_measurement = result["status"] in {"RESEARCH_CANDIDATE", "VALID_NOT_FASTER"} or (
        result["status"] == "INFRASTRUCTURE_FAILED"
        and result["reason_code"] == "UNSTABLE_MEASUREMENT"
    )
    if (
        result["evidence_class"] == "MEASURED_ATTEMPT"
        and result["schema_version"] == RESULT_SCHEMA_VERSION
    ):
        provenance = result["provenance"]
        if provenance is None:
            pass  # pre-provenance terminal failure: nothing started, nothing claimed
        elif not isinstance(provenance, dict):
            raise CampaignError("measured attempt provenance must be an object")
        elif provenance.get("measurement_state") not in {"NOT_STARTED", "MEASURED"}:
            raise CampaignError("provenance must state its measurement boundary explicitly")
        elif provenance["measurement_state"] == "NOT_STARTED" and (
            provenance.get("measurement_started_at") is not None
            or provenance.get("measurement_completed_at") is not None
        ):
            raise CampaignError("a not-started attempt must not claim measurement timestamps")
        elif provenance["measurement_state"] == "MEASURED":
            window = [provenance.get("measurement_started_at"), provenance.get("measurement_completed_at")]
            if not all(isinstance(value, str) and RFC3339_UTC_RE.fullmatch(value) for value in window):
                raise CampaignError("a measured attempt must carry a canonical UTC measurement window")
            started = dt.datetime.fromisoformat(window[0][:-1] + "+00:00")
            completed = dt.datetime.fromisoformat(window[1][:-1] + "+00:00")
            if completed < started:
                raise CampaignError("measurement completion cannot precede its start")
    if result["evidence_class"] == "MEASURED_ATTEMPT" and carries_measurement:
        _validate_attempt_tools(result["tools"])
        provenance = result["provenance"]
        if not isinstance(provenance, dict):
            raise CampaignError("valid measured attempt is missing provenance")
        _require_keys(
            provenance,
            {
                "upstream_repository", "upstream_commit", "upstream_tree",
                "measurement_started_at", "measurement_completed_at", "benchmark_commands",
            } | ({"measurement_state"} if result["schema_version"] == 6 else set())
            | ({"oracle_lock_sha256"} if "oracle_lock_sha256" in provenance else set()),
            "provenance",
        )
        if (
            not isinstance(provenance["upstream_repository"], str)
            or not SHA_RE.fullmatch(str(provenance["upstream_commit"]))
            or not SHA_RE.fullmatch(str(provenance["upstream_tree"]))
            or not isinstance(provenance["measurement_started_at"], str)
            or not provenance["measurement_started_at"]
            or not isinstance(provenance["measurement_completed_at"], str)
            or not provenance["measurement_completed_at"]
            or not isinstance(provenance["benchmark_commands"], list)
            or not provenance["benchmark_commands"]
            or not all(
                isinstance(command, list)
                and command
                and all(isinstance(token, str) and token for token in command)
                for command in provenance["benchmark_commands"]
            )
        ):
            raise CampaignError("invalid measured attempt provenance")
    elif result["evidence_class"] == "DEMONSTRATION_FIXTURE" and result["provenance"] is not None:
        raise CampaignError("demonstration fixture must not claim measured provenance")
    if not SAFE_ID_RE.fullmatch(str(result["candidate_id"])):
        raise CampaignError("invalid result candidate_id")
    if not SAFE_ID_RE.fullmatch(str(result["agent_id"])):
        raise CampaignError("invalid result agent_id")
    if AGENT_MODEL_RE.fullmatch(str(result["agent_model"])) is None:
        raise CampaignError("invalid result agent_model")
    if not re.fullmatch(r"[0-9a-f]{64}", str(result["patch_digest"])):
        raise CampaignError("invalid patch digest")
    if not isinstance(result["changed_paths"], list) or not all(isinstance(item, str) for item in result["changed_paths"]):
        raise CampaignError("invalid changed_paths")
    if not isinstance(result["gates"], list) or not isinstance(result["artifacts"], list):
        raise CampaignError("invalid result collections")
    runner_files = result["runner"].get("files") if isinstance(result["runner"], dict) else None
    if not isinstance(runner_files, dict):
        raise CampaignError("invalid runner identity")
    runner_file_set = set(runner_files)
    if (
        result["evidence_class"] == "DEMONSTRATION_FIXTURE"
        and runner_file_set == set(LEGACY_RUNNER_IDENTITY_FILES)
    ):
        expected_runner_files = LEGACY_RUNNER_IDENTITY_FILES
    elif runner_file_set == set(RUNNER_IDENTITY_FILES):
        expected_runner_files = RUNNER_IDENTITY_FILES
    elif runner_file_set == set(ORACLE_RUNNER_IDENTITY_FILES):
        expected_runner_files = ORACLE_RUNNER_IDENTITY_FILES
    elif runner_file_set == set(FAST_INPUT_ORACLE_RUNNER_IDENTITY_FILES):
        expected_runner_files = FAST_INPUT_ORACLE_RUNNER_IDENTITY_FILES
    else:
        raise CampaignError("runner identity uses an unknown closed file set")
    _validate_source_file_set_identity(
        result["runner"], expected_runner_files, "runner"
    )
    for artifact in result["artifacts"]:
        if not isinstance(artifact, dict) or set(artifact) != {"kind", "path", "sha256"}:
            raise CampaignError("invalid artifact entry")
        if not _safe_pattern(artifact["path"]) or not re.fullmatch(r"[0-9a-f]{64}", str(artifact["sha256"])):
            raise CampaignError("invalid artifact identity")
    if result_digest(result) != result["record_digest"]:
        raise CampaignError("result record digest mismatch")
    return result


def _validate_operation_measurements(
    measurement: dict[str, Any],
    campaign: dict[str, Any],
    *,
    pairs: int,
    mirrored_blocks: bool,
) -> tuple[bool, bool]:
    operations = campaign.get("oracle_protocol", {}).get("operations")
    if operations is None:
        if "operation_detail" in measurement:
            raise CampaignError(
                "legacy measurement must not carry per-operation evidence"
            )
        return True, True
    detail = measurement.get("operation_detail")
    if not isinstance(detail, dict) or set(detail) != set(operations):
        raise CampaignError("paired oracle measurement lacks exact operation detail")
    all_stable = True
    all_floors_cleared = True
    for operation in operations:
        retained = detail[operation]
        if not isinstance(retained, dict):
            raise CampaignError("oracle operation detail must be an object")
        baseline = retained.get("baseline_samples")
        candidate = retained.get("candidate_samples")
        if (
            not isinstance(baseline, list)
            or not isinstance(candidate, list)
            or len(baseline) != pairs
            or len(candidate) != pairs
            or not all(
                _is_finite_number(value) and value > 0
                for value in baseline + candidate
            )
        ):
            raise CampaignError(
                f"{operation} measurement samples contradict the campaign"
            )
        baseline_median = statistics.median(baseline)
        candidate_median = statistics.median(candidate)
        baseline_rmad = relative_mad(baseline)
        candidate_rmad = relative_mad(candidate)
        stable = (
            baseline_rmad <= campaign["measurement"]["max_relative_mad"]
            and candidate_rmad <= campaign["measurement"]["max_relative_mad"]
        )
        cross_detail: list[dict[str, Any]] = []
        cross_agreement: float | None = None
        geomean_ratio: float | None = None
        if mirrored_blocks and stable:
            ratios: list[float] = []
            for block in range(4):
                block_baseline = statistics.median(
                    baseline[block * 2 : block * 2 + 2]
                )
                block_candidate = statistics.median(
                    candidate[block * 2 : block * 2 + 2]
                )
                ratio = block_candidate / block_baseline
                ratios.append(ratio)
                cross_detail.append(
                    {
                        "block": block,
                        "baseline_median": block_baseline,
                        "candidate_median": block_candidate,
                        "ratio": ratio,
                    }
                )
            geomean_ratio = math.prod(ratios) ** 0.25
            cross_agreement = max(
                abs(ratio / geomean_ratio - 1) for ratio in ratios
            )
            stable = cross_agreement <= campaign["measurement"].get(
                "cross_block_max_deviation", 0.08
            )
        speedup = (
            1.0 / geomean_ratio
            if mirrored_blocks and stable and geomean_ratio and geomean_ratio > 0
            else baseline_median / candidate_median
            if stable
            else None
        )
        expected = {
            "baseline_samples": baseline,
            "candidate_samples": candidate,
            "baseline_median": baseline_median,
            "candidate_median": candidate_median,
            "baseline_relative_mad": baseline_rmad,
            "candidate_relative_mad": candidate_rmad,
            "stable": stable,
            "speedup": speedup,
            **(
                {
                    "cross_block_detail": cross_detail,
                    "cross_block_agreement": cross_agreement,
                }
                if mirrored_blocks and stable
                else {}
            ),
        }
        if set(retained) != set(expected):
            raise CampaignError(f"{operation} measurement detail has an invalid shape")
        for key, expected_value in expected.items():
            actual = retained[key]
            if isinstance(expected_value, float):
                if not _is_finite_number(actual) or not math.isclose(
                    actual, expected_value, rel_tol=1e-12, abs_tol=0.0
                ):
                    raise CampaignError(
                        f"{operation} measurement {key} contradicts retained samples"
                    )
            elif actual != expected_value:
                raise CampaignError(
                    f"{operation} measurement {key} contradicts retained samples"
                )
        all_stable = all_stable and stable
        floor = campaign["measurement"]["per_operation_minimum_speedup"][
            operation
        ]
        all_floors_cleared = (
            all_floors_cleared and speedup is not None and speedup >= floor
        )
    return all_stable, all_floors_cleared


def validate_measurement_claim(result: dict[str, Any], campaign: dict[str, Any]) -> None:
    measurement = result["measurement"]
    valid_status = result["status"] in {"RESEARCH_CANDIDATE", "VALID_NOT_FASTER"}
    unstable_infrastructure = (
        result["status"] == "INFRASTRUCTURE_FAILED"
        and result["reason_code"] == "UNSTABLE_MEASUREMENT"
    )
    v3_campaign = campaign["measurement"].get("quiet_preflight") is True
    noisy_host_infrastructure = (
        result["status"] == "INFRASTRUCTURE_FAILED"
        and result["reason_code"] == "NOISY_HOST"
    )
    if v3_campaign and noisy_host_infrastructure:
        validate_v3_noisy_host_preflights(
            result["gates"], campaign["measurement"].get("quiet_host")
        )
    if not valid_status and not unstable_infrastructure:
        if measurement is not None:
            raise CampaignError("non-valid result must not carry a measurement")
        return
    if v3_campaign:
        validate_v3_measurement_preflights(
            result["gates"], campaign["measurement"].get("quiet_host")
        )
    if result["evidence_class"] == "MEASURED_ATTEMPT":
        expected_host = campaign["measurement"]["host_policy"]
        if not isinstance(result["host"], dict) or any(
            result["host"].get(key) != value for key, value in expected_host.items()
        ):
            raise CampaignError("result host contradicts campaign policy")
        provenance = result["provenance"]
        if (
            provenance["upstream_repository"] != campaign["upstream"]["repository"]
            or provenance["upstream_commit"] != campaign["upstream"]["commit"]
            or provenance["upstream_tree"] != campaign["upstream"]["tree"]
        ):
            raise CampaignError("result source provenance contradicts campaign")
        expected_commands = (
            2 * campaign["measurement"]["warmup_runs"] + 16
            if v3_campaign
            else 2 * (campaign["measurement"]["warmup_runs"] + campaign["measurement"]["pairs"])
        )
        if len(provenance["benchmark_commands"]) != expected_commands:
            raise CampaignError("result benchmark command count contradicts campaign")
        if v3_campaign:
            expected_samples = 8  # four mirrored blocks, four runs each, per side
            if len(measurement.get("baseline_samples", [])) != expected_samples or len(
                measurement.get("candidate_samples", [])
            ) != expected_samples:
                raise CampaignError("v3 result sample count contradicts the mirrored block schedule")
    if not isinstance(measurement, dict):
        raise CampaignError("valid result must carry a measurement")
    if not v3_campaign and (
        "cross_block_detail" in measurement
        or "cross_block_agreement" in measurement
    ):
        raise CampaignError("non-v3 result must not carry cross-block evidence")
    required = {
        "metric", "unit", "baseline_samples", "candidate_samples", "baseline_median",
        "candidate_median", "baseline_relative_mad", "candidate_relative_mad", "stable", "speedup",
    } | (
        {"cross_block_detail", "cross_block_agreement"}
        if v3_campaign
        else set()
    ) | (
        {"operation_detail"}
        if campaign.get("oracle_protocol", {}).get("operations") is not None
        else set()
    )
    _require_keys(measurement, required, "measurement")
    pairs = 8 if v3_campaign else campaign["measurement"]["pairs"]
    baseline = measurement["baseline_samples"]
    candidate = measurement["candidate_samples"]
    if not isinstance(baseline, list) or not isinstance(candidate, list) or len(baseline) != pairs or len(candidate) != pairs:
        raise CampaignError("measurement sample count contradicts campaign")
    if not all(_is_finite_number(value) and value > 0 for value in baseline + candidate):
        raise CampaignError("measurement samples must be finite positive numbers")
    expected_baseline_median = statistics.median(baseline)
    expected_candidate_median = statistics.median(candidate)
    expected_baseline_rmad = relative_mad(baseline)
    expected_candidate_rmad = relative_mad(candidate)
    side_stable = (
        expected_baseline_rmad <= campaign["measurement"]["max_relative_mad"]
        and expected_candidate_rmad <= campaign["measurement"]["max_relative_mad"]
    )
    operations_stable, operation_floors_cleared = _validate_operation_measurements(
        measurement,
        campaign,
        pairs=pairs,
        mirrored_blocks=v3_campaign,
    )
    expected_stable = side_stable and operations_stable
    expected_speedup = (
        expected_baseline_median / expected_candidate_median
        if expected_stable
        else None
    )
    if v3_campaign:
        block_ratios: list[float] = []
        expected_detail: list[dict[str, Any]] = []
        cross_block_agreement: float | None = None
        if expected_stable:
            for block in range(4):
                block_baseline = statistics.median(
                    baseline[block * 2 : block * 2 + 2]
                )
                block_candidate = statistics.median(
                    candidate[block * 2 : block * 2 + 2]
                )
                ratio = block_candidate / block_baseline
                block_ratios.append(ratio)
                expected_detail.append(
                    {
                        "block": block,
                        "baseline_median": block_baseline,
                        "candidate_median": block_candidate,
                        "ratio": ratio,
                    }
                )
            geomean = math.prod(block_ratios) ** 0.25
            cross_block_agreement = max(
                abs(ratio / geomean - 1) for ratio in block_ratios
            )
            expected_stable = operations_stable and (
                cross_block_agreement
                <= campaign["measurement"].get("cross_block_max_deviation", 0.08)
            )
            expected_speedup = 1.0 / geomean if expected_stable else None

        detail = measurement.get("cross_block_detail")
        retained_agreement = measurement.get("cross_block_agreement")
        if expected_stable:
            if not isinstance(detail, list) or len(detail) != len(expected_detail):
                raise CampaignError("stable v3 result lacks its four block ratios")
            for actual, expected in zip(detail, expected_detail, strict=True):
                if not isinstance(actual, dict) or set(actual) != set(expected):
                    raise CampaignError("v3 block detail has an invalid shape")
                if actual["block"] != expected["block"] or any(
                    not _is_finite_number(actual[field])
                    or not math.isclose(
                        actual[field], expected[field], rel_tol=1e-12, abs_tol=0.0
                    )
                    for field in ("baseline_median", "candidate_median", "ratio")
                ):
                    raise CampaignError("v3 block detail contradicts retained samples")
            if not _is_finite_number(retained_agreement) or not math.isclose(
                retained_agreement,
                cross_block_agreement,
                rel_tol=1e-12,
                abs_tol=0.0,
            ):
                raise CampaignError("v3 cross-block agreement contradicts retained samples")
        elif detail is not None or retained_agreement is not None:
            raise CampaignError("unstable v3 result must suppress block ratios")
    checks = (
        (measurement["baseline_median"], expected_baseline_median, "baseline median"),
        (measurement["candidate_median"], expected_candidate_median, "candidate median"),
        (measurement["baseline_relative_mad"], expected_baseline_rmad, "baseline relative MAD"),
        (measurement["candidate_relative_mad"], expected_candidate_rmad, "candidate relative MAD"),
    )
    for actual, expected, label in checks:
        if not _is_finite_number(actual) or not math.isclose(actual, expected, rel_tol=1e-12, abs_tol=0.0):
            raise CampaignError(f"measurement {label} was not derived from samples")
    if measurement["unit"] != "ns" or not isinstance(measurement["metric"], str) or not measurement["metric"]:
        raise CampaignError("invalid measurement metric")
    if measurement["stable"] is not expected_stable:
        raise CampaignError("measurement stability contradicts samples")
    if expected_speedup is None:
        if measurement["speedup"] is not None:
            raise CampaignError("unstable measurement must suppress speedup")
    elif not _is_finite_number(measurement["speedup"]) or not math.isclose(
        measurement["speedup"], expected_speedup, rel_tol=1e-12, abs_tol=0.0
    ):
        raise CampaignError("measurement speedup was not derived from samples")
    if unstable_infrastructure:
        paired_gates = [
            gate for gate in result["gates"]
            if isinstance(gate, dict) and gate.get("name") == "paired-measurement"
        ]
        if expected_stable or len(paired_gates) != 1 or paired_gates[0].get("outcome") != "infrastructure_failed":
            raise CampaignError("unstable infrastructure result contradicts samples or gates")
        return
    floor = campaign["measurement"]["minimum_speedup"]
    expected_status = (
        "RESEARCH_CANDIDATE"
        if expected_speedup is not None
        and expected_speedup >= floor
        and operation_floors_cleared
        else "VALID_NOT_FASTER"
    )
    if result["status"] != expected_status:
        raise CampaignError("result status contradicts recomputed measurement")
    required_gates = {"edit-surface", "visible_checks", "reserved_checks", "proof_smoke", "paired-measurement"}
    passed_names = {gate.get("name") for gate in result["gates"] if isinstance(gate, dict) and gate.get("outcome") == "passed"}
    if not required_gates.issubset(passed_names) or any(
        not isinstance(gate, dict) or gate.get("outcome") != "passed" for gate in result["gates"]
    ):
        raise CampaignError("valid result does not have an all-passing gate record")
    accepted, rejected = classify_paths(result["changed_paths"], campaign)
    if rejected or accepted != sorted(result["changed_paths"]):
        raise CampaignError("result changed paths contradict campaign policy")


def validate_profile(profile: Any, campaign: dict[str, Any], profile_root: Path) -> dict[str, Any]:
    """Accept only a complete pinned profile whose commands and retained logs replay exactly."""
    if not isinstance(profile, dict):
        raise CampaignError("profile must be an object")
    _require_keys(
        profile,
        {
            "schema_version", "campaign_id", "campaign_digest", "upstream_repository",
            "upstream_commit", "upstream_tree", "state", "measurement_started_at",
            "measurement_completed_at", "host", "environment", "tools", "runner",
            "selected_kernel", "selection_reason", "measurements", "non_claim",
        },
        "profile",
    )
    if profile["schema_version"] != 2 or profile["state"] != "MEASURED_ENGINEERING_PROFILE":
        raise CampaignError("unsupported profile schema or state")
    if profile["campaign_id"] != campaign["campaign_id"]:
        raise CampaignError("profile belongs to a different campaign")
    if profile["upstream_commit"] != campaign["upstream"]["commit"]:
        raise CampaignError("profile uses a different upstream commit")
    if profile["upstream_repository"] != campaign["upstream"]["repository"]:
        raise CampaignError("profile uses a different upstream repository")
    if profile["campaign_digest"] != sha256_bytes(canonical_json_bytes(campaign)):
        raise CampaignError("profile uses a stale campaign digest")
    if profile["upstream_tree"] != campaign["upstream"]["tree"]:
        raise CampaignError("profile source tree contradicts campaign")
    if profile["environment"] != campaign["measurement"]["environment"]:
        raise CampaignError("profile environment contradicts campaign")
    if not isinstance(profile["host"], dict) or not isinstance(profile["measurements"], list):
        raise CampaignError("invalid profile host or measurements")
    if any(
        profile["host"].get(key) != value
        for key, value in campaign["measurement"]["host_policy"].items()
    ):
        raise CampaignError("profile host contradicts campaign policy")
    if not isinstance(profile["tools"], dict) or set(profile["tools"]) != {
        "cargo", "cargo_proxy", "rustc", "python",
    }:
        raise CampaignError("invalid profile tool identities")
    for name, tool in profile["tools"].items():
        if not isinstance(tool, dict) or set(tool) != {"path", "sha256", "version"}:
            raise CampaignError(f"invalid profile {name} identity")
        if (
            not Path(str(tool["path"])).is_absolute()
            or not re.fullmatch(r"[0-9a-f]{64}", str(tool["sha256"]))
            or not isinstance(tool["version"], str)
            or not tool["version"].strip()
        ):
            raise CampaignError(f"invalid profile {name} identity")
    _validate_source_file_set_identity(
        profile["runner"], PROFILE_RUNNER_IDENTITY_FILES, "profile runner"
    )
    if len(profile["measurements"]) != len(PROFILE_MATRIX):
        raise CampaignError("profile measurement matrix is incomplete")
    for measurement, expected in zip(profile["measurements"], PROFILE_MATRIX, strict=True):
        if not isinstance(measurement, dict) or set(measurement) != {
            "name", "metric", "unit", "value", "command", "duration_seconds", "log",
        }:
            raise CampaignError("invalid profile measurement")
        value = measurement["value"]
        if measurement["unit"] != "ns" or not isinstance(value, (int, float)) or not math.isfinite(value) or value <= 0:
            raise CampaignError("profile measurement must be finite positive nanoseconds")
        duration = measurement["duration_seconds"]
        if not isinstance(duration, (int, float)) or not math.isfinite(duration) or duration < 0:
            raise CampaignError("profile measurement duration must be finite and non-negative")
        command = measurement["command"]
        if (
            not isinstance(command, list)
            or len(command) != 16
            or not all(isinstance(token, str) and token for token in command)
        ):
            raise CampaignError("profile measurement is missing its command")
        if command[0] != profile["tools"]["python"]["path"] or command[1:3] != ["-I", "-S"]:
            raise CampaignError("profile measurement did not use the recorded isolated Python")
        if command[3] != "scripts/criterion_metric.py":
            raise CampaignError("profile measurement used an unexpected helper")
        flags = command[4::2]
        values = command[5::2]
        expected_flags = [
            "--worktree", "--target-dir", "--toolchain", "--bench", "--filter",
            "--result-fragment",
        ]
        if flags != expected_flags:
            raise CampaignError("profile measurement command shape is not canonical")
        name, bench, filter_value, fragment = expected
        if (
            measurement["name"] != name
            or not Path(values[0]).is_absolute()
            or not Path(values[1]).is_absolute()
            or values[2:] != [campaign["upstream"]["toolchain"], bench, filter_value, fragment]
        ):
            raise CampaignError("profile measurement does not match the evaluator matrix")
        log = measurement["log"]
        if not isinstance(log, dict) or set(log) != {"path", "sha256"}:
            raise CampaignError("invalid profile log identity")
        path = _confined_regular_file(profile_root, log["path"])
        if sha256_file(path) != log["sha256"]:
            raise CampaignError("profile log digest mismatch")
        metric_name, replayed_value = parse_metric(
            path.read_text(encoding="utf-8", errors="replace")
        )
        if metric_name != measurement["metric"] or not math.isclose(
            replayed_value, value, rel_tol=1e-12, abs_tol=0.0
        ):
            raise CampaignError("profile value contradicts retained log")
    return profile


def _confined_regular_file(root: Path, relative: str) -> Path:
    if not isinstance(relative, str) or not _safe_pattern(relative):
        raise CampaignError("artifact path must be a safe relative string")
    current = root
    for part in PurePosixPath(relative).parts:
        current = current / part
        if current.is_symlink():
            raise CampaignError(f"artifact path contains a symlink: {relative}")
    try:
        resolved = current.resolve(strict=True)
    except OSError as exc:
        raise CampaignError(f"retained artifact is unavailable: {relative}") from exc
    root_resolved = root.resolve(strict=True)
    if not resolved.is_relative_to(root_resolved) or not resolved.is_file():
        raise CampaignError(f"retained artifact escapes its root or is not a file: {relative}")
    return resolved


def _verified_artifact_bytes(
    root: Path, relative: str, expected_digest: str, *, capture_limit: int | None
) -> bytes | None:
    """Hash and optionally retain the same bytes from a no-follow descriptor.

    The evaluator selects the root; its ancestors may include platform aliases
    such as macOS /var. The root itself and every artifact component beneath it
    are no-follow. Parsing uses retained bytes, never a later pathname reopen.
    """
    if not isinstance(relative, str) or not _safe_pattern(relative):
        raise CampaignError("artifact path must be a safe relative string")
    descriptor = -1
    try:
        descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        for part in PurePosixPath(relative).parts[:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
        child = os.open(
            PurePosixPath(relative).name,
            os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
            dir_fd=descriptor,
        )
        os.close(descriptor)
        descriptor = child
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise CampaignError("retained artifact is not a regular file")
        if capture_limit is not None and before.st_size > capture_limit:
            raise CampaignError("retained benchmark log exceeds campaign byte bound")
        digest = hashlib.sha256()
        captured = bytearray() if capture_limit is not None else None
        remaining = before.st_size
        while remaining:
            chunk = os.read(descriptor, min(remaining, 1024 * 1024))
            if not chunk:
                raise CampaignError("retained artifact changed during validation")
            remaining -= len(chunk)
            digest.update(chunk)
            if captured is not None:
                captured.extend(chunk)
        after = os.fstat(descriptor)
        if (os.read(descriptor, 1) or before.st_size != after.st_size
                or before.st_mtime_ns != after.st_mtime_ns
                or before.st_ctime_ns != after.st_ctime_ns):
            raise CampaignError("retained artifact changed during validation")
        if digest.hexdigest() != expected_digest:
            raise CampaignError(f"retained artifact digest mismatch: {relative}")
        return bytes(captured) if captured is not None else None
    except OSError as exc:
        raise CampaignError(f"retained artifact is unavailable: {relative}") from exc
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def _verify_result_activation_binding(
    result: dict[str, Any],
    campaign: dict[str, Any],
    verified: list[tuple[dict[str, Any], bytes | None]],
    *,
    calibration_result: bool,
    calibration_preview_result: bool,
    freeze_receipt_digest: str | None,
) -> None:
    """Require a terminal, signed activation binding for non-calibration runs."""
    activation_gates = [
        gate
        for gate in result["gates"]
        if isinstance(gate, dict) and gate.get("name") == "activation-authorization"
    ]
    activation_artifacts = [
        (artifact, raw)
        for artifact, raw in verified
        if artifact["kind"] in {"activation-decision", "activation-public-key"}
    ]
    if calibration_result:
        allowed_candidate_ids = (
            {"calibration-linux-x86-preview-01"}
            if calibration_preview_result
            else {
                "calibration-linux-x86-aa-01",
                "calibration-linux-x86-aa-02",
                "calibration-linux-x86-aa-03",
            }
        )
        if (
            result["candidate_id"] not in allowed_candidate_ids
            or result["agent_id"] != "evaluator-calibration"
            or result["agent_model"] != "evaluator-owned no-change"
            or activation_gates
            or activation_artifacts
        ):
            raise CampaignError("calibration result cannot claim activation authorization")
        return
    if len(activation_gates) != 1:
        raise CampaignError("activated result is missing its authorization binding")
    activation_gate = activation_gates[0]
    if activation_gate.get("outcome") == "infrastructure_failed":
        if (
            set(activation_gate) != {"name", "outcome"}
            or activation_artifacts
            or result["status"] != "INFRASTRUCTURE_FAILED"
            or result["reason_code"] != "ACTIVATION_AUTHORIZATION_CHANGED"
        ):
            raise CampaignError("failed activation binding has an invalid result state")
        return
    if (
        activation_gate.get("outcome") != "passed"
        or set(activation_gate) != {"name", "outcome", "decision_digest"}
    ):
        raise CampaignError("activated result has an invalid authorization outcome")
    decision_artifacts = [
        (artifact, raw)
        for artifact, raw in activation_artifacts
        if artifact["kind"] == "activation-decision"
    ]
    authority_artifacts = [
        (artifact, raw)
        for artifact, raw in activation_artifacts
        if artifact["kind"] == "activation-public-key"
    ]
    if len(decision_artifacts) != 1 or len(authority_artifacts) != 1:
        raise CampaignError("activated result must retain one decision and authority")
    decision_raw = decision_artifacts[0][1]
    public_pem = authority_artifacts[0][1]
    if not isinstance(decision_raw, bytes) or not isinstance(public_pem, bytes):
        raise CampaignError("activation binding artifacts are unavailable")
    try:
        decision = json.loads(decision_raw)
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise CampaignError("retained activation decision is invalid") from exc
    if not isinstance(decision, dict) or canonical_json_bytes(decision) != decision_raw:
        raise CampaignError("retained activation decision is not canonical JSON")
    from .campaign_freeze import validate_activation_attestation

    if (
        not isinstance(freeze_receipt_digest, str)
        or SHA256_RE.fullmatch(freeze_receipt_digest) is None
    ):
        raise CampaignError("campaign freeze receipt binding is unavailable")
    validated = validate_activation_attestation(
        campaign,
        decision,
        public_pem=public_pem,
        freeze_receipt_digest=freeze_receipt_digest,
    )
    if activation_gate["decision_digest"] != validated["decision_digest"]:
        raise CampaignError("activation decision contradicts result binding")


def _reconstruct_paired_source_bindings(
    campaign: dict[str, Any],
    result: dict[str, Any],
    patch_bytes: bytes,
    source: Path,
    *,
    allow_no_change: bool,
) -> dict[str, str]:
    """Rebuild baseline and candidate identities from trusted source + patch."""
    with tempfile.TemporaryDirectory(prefix="pvfast-source-replay-") as temporary:
        root = Path(temporary)
        worktree = root / "candidate"
        patch_path = root / "candidate.patch"
        patch_path.write_bytes(patch_bytes)
        with pinned_profile_worktree(source, campaign, worktree):
            baseline = tracked_source_content_identity(
                worktree, campaign["upstream"]["commit"]
            )
            applied = subprocess.run(
                [
                    str(find_tool("git")),
                    "-c",
                    "core.hooksPath=/dev/null",
                    "-c",
                    "core.fsmonitor=false",
                    "-C",
                    str(worktree),
                    "apply",
                    "--index",
                    str(patch_path),
                ],
                text=True,
                capture_output=True,
                env=clean_environment({}),
            )
            if applied.returncode != 0:
                raise CampaignError("retained patch does not apply to pinned source")
            paths = changed_paths(worktree, campaign["upstream"]["commit"])
            accepted, rejected = classify_paths(paths, campaign)
            if (
                paths != result["changed_paths"]
                or (not paths and not allow_no_change)
                or rejected
                or accepted != sorted(paths)
            ):
                raise CampaignError(
                    "retained patch contradicts the measured edit surface"
                )
            validate_changed_files(
                worktree, paths, campaign["upstream"]["commit"]
            )
            candidate = tracked_source_content_identity(
                worktree, campaign["upstream"]["commit"]
            )
    # A/A calibration deliberately executes the baseline worker under both
    # logical labels. Replay must therefore expect the baseline source binding
    # for both labels even though the retained no-change patch changes bytes.
    return {
        "baseline": baseline,
        "candidate": baseline if allow_no_change else candidate,
    }


def verify_result_artifacts(
    result: dict[str, Any],
    campaign: dict[str, Any],
    artifacts_root: Path,
    oracle_request_inventory: set[tuple[str, ...]] | None = None,
    freeze_receipt_digest: str | None = None,
    source: Path | None = None,
    *,
    _calibration_result: bool = False,
    _calibration_preview_result: bool = False,
) -> None:
    if result["evidence_class"] == "DEMONSTRATION_FIXTURE":
        if result["artifacts"]:
            raise CampaignError("demonstration fixture must not claim retained artifacts")
        return
    if not artifacts_root.is_dir() or artifacts_root.is_symlink():
        raise CampaignError("artifact root must be a real directory")
    verified: list[tuple[dict[str, Any], bytes | None]] = []
    for artifact in result["artifacts"]:
        parts = PurePosixPath(artifact["path"]).parts
        if not parts or parts[0] != result["attempt_id"]:
            raise CampaignError("retained artifact crosses its attempt boundary")
        raw = _verified_artifact_bytes(
            artifacts_root,
            artifact["path"],
            artifact["sha256"],
            capture_limit=(
                MAX_CANDIDATE_PATCH_BYTES
                if artifact["kind"] == "patch"
                else campaign["measurement"]["max_log_bytes"]
                if artifact["kind"] in {
                    "benchmark-log",
                    "oracle-worker-measurement-evidence",
                }
                else (
                    64 * 1024
                    if artifact["kind"]
                    in {"activation-decision", "activation-public-key"}
                    else None
                )
            ),
        )
        verified.append((artifact, raw))
    patches = [
        (artifact, path)
        for artifact, path in verified
        if artifact["kind"] == "patch"
    ]
    if len(patches) != 1:
        raise CampaignError("measured attempt must retain exactly one candidate patch")
    if patches[0][0]["sha256"] != result["patch_digest"]:
        raise CampaignError("retained patch digest contradicts result patch identity")
    if campaign.get("activation", {}).get("state") == "CALIBRATION_REQUIRED":
        _verify_result_activation_binding(
            result,
            campaign,
            verified,
            calibration_result=_calibration_result,
            calibration_preview_result=_calibration_preview_result,
            freeze_receipt_digest=freeze_receipt_digest,
        )
    carries_measurement = result["status"] in {"RESEARCH_CANDIDATE", "VALID_NOT_FASTER"} or (
        result["status"] == "INFRASTRUCTURE_FAILED"
        and result["reason_code"] == "UNSTABLE_MEASUREMENT"
    )
    if not carries_measurement:
        return
    if "oracle" in campaign["commands"]:
        expected_source_bindings = None
        if "operations" in campaign["oracle_protocol"]:
            if source is None:
                raise CampaignError(
                    "paired oracle replay requires the pinned upstream source"
                )
            patch_bytes = patches[0][1]
            if patch_bytes is None:
                raise CampaignError("retained patch bytes are unavailable")
            expected_source_bindings = _reconstruct_paired_source_bindings(
                campaign,
                result,
                patch_bytes,
                source,
                allow_no_change=_calibration_result,
            )
        _verify_oracle_measurement_artifact(
            result,
            campaign,
            verified,
            oracle_request_inventory,
            expected_source_bindings,
        )
        return
    warmup_events = campaign["measurement"]["warmup_runs"] * 2
    expected_events: list[tuple[int, str]] = []
    event = 0
    for _ in range(campaign["measurement"]["warmup_runs"]):
        expected_events.extend(((event, "baseline"), (event + 1, "candidate")))
        event += 2
    for pair in range(campaign["measurement"]["pairs"]):
        order = ("baseline", "candidate") if pair % 2 == 0 else ("candidate", "baseline")
        for side in order:
            expected_events.append((event, side))
            event += 1
    samples: dict[str, list[tuple[int, float]]] = {"baseline": [], "candidate": []}
    metric_name: str | None = None
    pattern = re.compile(r"^benchmark-(\d+)-(baseline|candidate)\.log$")
    observed_events: list[tuple[int, str]] = []
    for artifact, raw in verified:
        if artifact["kind"] != "benchmark-log":
            continue
        match = pattern.fullmatch(PurePosixPath(artifact["path"]).name)
        if not match:
            raise CampaignError("benchmark artifact name does not encode its event and side")
        event = int(match.group(1))
        observed_events.append((event, match.group(2)))
        if event < warmup_events:
            continue
        name, value = parse_metric(raw.decode("utf-8", errors="replace"))
        if metric_name is not None and metric_name != name:
            raise CampaignError("retained benchmark metric changed within an attempt")
        metric_name = name
        samples[match.group(2)].append((event, value))
    if sorted(observed_events) != sorted(expected_events):
        raise CampaignError("retained benchmark log inventory contradicts measurement policy")
    for side in ("baseline", "candidate"):
        observed = [value for _event, value in sorted(samples[side])]
        if observed != result["measurement"][f"{side}_samples"]:
            raise CampaignError(f"retained {side} benchmark logs contradict samples")
    if metric_name != result["measurement"]["metric"]:
        raise CampaignError("retained benchmark logs contradict metric identity")


def _timed_cpu_service_metrics(
    containment: Any,
    wall_seconds: Any,
    cpu_affinity: Any,
) -> dict[str, float]:
    """Derive effective CPU service from retained cgroup interval counters."""
    if (
        not isinstance(containment, dict)
        or not isinstance(wall_seconds, (int, float))
        or isinstance(wall_seconds, bool)
        or not math.isfinite(wall_seconds)
        or wall_seconds <= 0
        or not isinstance(cpu_affinity, list)
        or not cpu_affinity
    ):
        raise ValueError("missing wall time, affinity, or containment evidence")
    timed_cpu = containment.get("timed_cpu_accounting")
    delta = timed_cpu.get("delta") if isinstance(timed_cpu, dict) else None
    usage_usec = delta.get("cpu_usage_usec") if isinstance(delta, dict) else None
    if type(usage_usec) is not int or usage_usec < 0:
        raise ValueError("missing timed cpu_usage_usec")
    window = timed_cpu.get("service_window")
    names = (
        "counter_start_before_monotonic",
        "counter_start_after_monotonic",
        "scored_start_monotonic",
        "scored_end_monotonic",
        "counter_end_before_monotonic",
        "counter_end_after_monotonic",
    )
    if not isinstance(window, dict) or set(window) != set(names) or any(
        not isinstance(window[name], (int, float))
        or isinstance(window[name], bool)
        or not math.isfinite(window[name])
        for name in names
    ):
        raise ValueError("missing timed CPU service window")
    values = [window[name] for name in names]
    if not (values[0] <= values[1] <= values[2] < values[3] <= values[4] <= values[5]):
        raise ValueError("timed CPU service window is out of order")
    if not math.isclose(values[3] - values[2], wall_seconds, rel_tol=1e-12, abs_tol=1e-9):
        raise ValueError("timed CPU service window contradicts scored wall time")
    # The cgroup reads bracket the narrower score clock. Subtract the most CPU
    # the worker could have consumed outside that clock before applying a floor.
    outside_seconds = (values[2] - values[0]) + (values[5] - values[3])
    capacity = len(cpu_affinity)
    lower_usage = max(0.0, usage_usec - capacity * outside_seconds * 1_000_000.0)
    upper_usage = min(float(usage_usec), capacity * wall_seconds * 1_000_000.0)
    if lower_usage > upper_usage + 1e-6:
        raise ValueError("timed CPU service exceeds the scored capacity")
    lower_effective_cpus = lower_usage / (float(wall_seconds) * 1_000_000.0)
    upper_effective_cpus = upper_usage / (float(wall_seconds) * 1_000_000.0)
    utilization = lower_effective_cpus / capacity
    if not all(math.isfinite(value) for value in (
        lower_effective_cpus, upper_effective_cpus, utilization,
    )):
        raise ValueError("non-finite timed CPU service")
    return {
        "effective_cpus": lower_effective_cpus,
        "upper_effective_cpus": upper_effective_cpus,
        "utilization": utilization,
    }


def _parse_canonical_oracle_salt(value: Any) -> int:
    """Parse retained evidence only after checking canonical, bounded ASCII decimal."""
    if (
        not isinstance(value, str)
        or not value
        or not value.isascii()
        or not value.isdigit()
        or len(value) > 39
        or (len(value) > 1 and value.startswith("0"))
    ):
        raise CampaignError("retained oracle salt is not canonical ASCII decimal")
    try:
        salt = int(value)
    except ValueError as exc:
        raise CampaignError("retained oracle salt is invalid") from exc
    if salt >= 2**128:
        raise CampaignError("retained oracle salt exceeds the protocol range")
    return salt


def _baseline_timed_cpu_service_failure(
    *,
    label: str,
    phase: str,
    containment: Any,
    wall_seconds: Any,
    cpu_affinity: Any,
    minimum_timed_seconds: float,
    minimum_utilization: float,
) -> tuple[str, str] | None:
    """Return the typed infrastructure failure for an unfair baseline event."""
    if label != "baseline" or phase != "measurement":
        return None
    try:
        service = _timed_cpu_service_metrics(
            containment, wall_seconds, cpu_affinity
        )
    except ValueError as exc:
        return (
            "INSUFFICIENT_CPU_SERVICE",
            f"baseline timed CPU service is invalid: {exc}",
        )
    if wall_seconds < minimum_timed_seconds:
        return (
            "TIMED_WINDOW_TOO_SHORT",
            "baseline timed window is below the frozen floor",
        )
    if service["utilization"] < minimum_utilization:
        return (
            "INSUFFICIENT_CPU_SERVICE",
            "baseline did not receive the frozen minimum CPU service",
        )
    return None


def _verify_paired_oracle_measurement_artifact(
    result: dict[str, Any],
    campaign: dict[str, Any],
    evidence: dict[str, Any],
    request_inventory: set[tuple[str, ...]] | None,
    expected_source_bindings: dict[str, str],
) -> None:
    protocol = campaign["oracle_protocol"]
    operations = protocol["operations"]
    timing_mode = protocol.get("timing_mode")
    phased = timing_mode in PHASED_ORACLE_TIMING_MODES
    stable = timing_mode in STABLE_ORACLE_TIMING_MODES
    deferred_completion = timing_mode in DEFERRED_ORACLE_TIMING_MODES
    service_qualified = timing_mode == STABLE_ORACLE_TIMING_V4
    expected_top = {
        "kind",
        "protocol_version",
        "measurement_log",
        "requests_per_sample",
        "containment_requested",
        "timing_boundary",
        "operations",
        "worker_bindings",
        "events",
        *({"timing_mode"} if phased else set()),
        *({"input_generation"} if "input_generation" in protocol else set()),
        *(
            {"cpu_quota_headroom_slots"}
            if "cpu_quota_headroom_slots" in protocol
            else set()
        ),
        *(
            {"warmup_requests_per_sample", "thread_pinning"}
            if stable
            else set()
        ),
        *(
            {"worker_memory_bytes", "baseline_minimum_timed_seconds"}
            if service_qualified
            else set()
        ),
    }
    if (
        set(evidence) != expected_top
        or evidence["kind"] != "oracle-worker-measurement"
        or evidence["protocol_version"]
        != (
            8
            if service_qualified
            else 7
            if deferred_completion
            else 6
            if stable
            else 5
            if phased
            else 3
        )
        or evidence["measurement_log"] != protocol["measurement_log"]
        or evidence["requests_per_sample"] != protocol["requests_per_sample"]
        or evidence["operations"] != operations
        or (phased and evidence["timing_mode"] != protocol["timing_mode"])
        or (
            "input_generation" in protocol
            and evidence["input_generation"] != protocol["input_generation"]
        )
        or (
            "cpu_quota_headroom_slots" in protocol
            and evidence["cpu_quota_headroom_slots"]
            != protocol["cpu_quota_headroom_slots"]
        )
        or (
            stable
            and (
                evidence["warmup_requests_per_sample"]
                != protocol["warmup_requests_per_sample"]
                or evidence["thread_pinning"] != protocol["thread_pinning"]
            )
        )
        or (
            service_qualified
            and (
                evidence["worker_memory_bytes"]
                != protocol["worker_memory_bytes"]
                or evidence["baseline_minimum_timed_seconds"]
                != protocol["baseline_minimum_timed_seconds"]
            )
        )
        or not isinstance(evidence["events"], list)
    ):
        raise CampaignError("retained paired oracle evidence contradicts campaign")
    containment_requested = evidence["containment_requested"]
    supported_containment = {"cgroup-supervised", "process-group"}
    activation_containment = campaign.get("activation", {}).get(
        "containment_profile"
    )
    if (
        not isinstance(containment_requested, str)
        or containment_requested not in supported_containment
        or (
            activation_containment is not None
            and containment_requested != activation_containment
        )
    ):
        raise CampaignError("retained paired oracle containment mode is invalid")
    expected_timing_boundary = (
        "AFTER_PINNED_IN_PROCESS_WARMUP_AND_MEASURED_PRELOAD_RESPONSES_"
        "THROUGH_COMPACT_RUN_COMPLETION_EXCLUDING_OUTPUT_ENCODING_AND_FETCH"
        if deferred_completion
        else
        "AFTER_PINNED_IN_PROCESS_WARMUP_AND_MEASURED_PRELOAD_RESPONSES_"
        "THROUGH_COMMITTED_RUN_RESPONSE_EXCLUDING_RESULT_FETCH"
        if stable
        else "AFTER_PRELOAD_RESPONSES_THROUGH_COMMITTED_RUN_RESPONSE_EXCLUDING_RESULT_FETCH"
        if phased
        else "AFTER_PREPARATION_RESPONSE_THROUGH_WORKER_MAIN_EXIT_INCLUDING_IPC"
        if containment_requested == "cgroup-supervised"
        else "AFTER_PREPARATION_RESPONSE_THROUGH_POST_TEARDOWN_OBSERVATION_INCLUDING_IPC"
    )
    if evidence["timing_boundary"] != expected_timing_boundary:
        raise CampaignError("retained paired oracle timing boundary is invalid")
    worker_bindings = evidence["worker_bindings"]
    if (
        not isinstance(worker_bindings, dict)
        or set(worker_bindings) != {"baseline", "candidate"}
        or any(
            not isinstance(binding, dict)
            or set(binding) != {"worker_sha256", "source_content_sha256"}
            or any(
                not isinstance(binding[field], str)
                or SHA256_RE.fullmatch(binding[field]) is None
                for field in ("worker_sha256", "source_content_sha256")
            )
            for binding in worker_bindings.values()
        )
    ):
        raise CampaignError("retained paired oracle worker bindings are invalid")
    if (
        set(expected_source_bindings) != {"baseline", "candidate"}
        or any(
            worker_bindings[side]["source_content_sha256"]
            != expected_source_bindings[side]
            for side in ("baseline", "candidate")
        )
    ):
        raise CampaignError(
            "retained paired oracle source binding contradicts reconstructed source"
        )

    logical_events: list[tuple[str, str, int, int, int]] = []
    stream = 0
    sample_event = 0
    for warmup in range(campaign["measurement"]["warmup_runs"]):
        order = (
            ("baseline", "candidate")
            if warmup % 2 == 0
            else ("candidate", "baseline")
        )
        request_seed = sample_event
        for side in order:
            logical_events.append(
                ("warmup", side, stream, request_seed, sample_event)
            )
            sample_event += 1
        stream += 1
    if campaign["measurement"].get("quiet_preflight") is True:
        blocks = (
            ("baseline", "candidate", "candidate", "baseline"),
            ("candidate", "baseline", "baseline", "candidate"),
            ("candidate", "baseline", "baseline", "candidate"),
            ("baseline", "candidate", "candidate", "baseline"),
        )
        for block in blocks:
            block_start = sample_event
            for half in range(2):
                request_seed = block_start + half
                for side in block[half * 2 : half * 2 + 2]:
                    logical_events.append(
                        (
                            "measurement",
                            side,
                            stream,
                            request_seed,
                            sample_event,
                        )
                    )
                    sample_event += 1
                stream += 1
    else:
        for pair in range(campaign["measurement"]["pairs"]):
            order = (
                ("baseline", "candidate")
                if pair % 2 == 0
                else ("candidate", "baseline")
            )
            request_seed = sample_event
            for side in order:
                logical_events.append(
                    ("measurement", side, stream, request_seed, sample_event)
                )
                sample_event += 1
            stream += 1
    expected = [
        (*logical, operation)
        for logical in logical_events
        for operation in operations
    ]
    events = evidence["events"]
    if len(events) != len(expected):
        raise CampaignError("retained paired oracle event count is invalid")

    event_keys = {
        "event",
        "sample_event",
        "phase",
        "side",
        "operation",
        "request_set",
        "worker_sha256",
        "status",
        "reason",
        "setup_seconds",
        "preparation_output_sha256",
        "wall_seconds",
        "output_sha256",
        "containment",
        "timing_boundary",
        *(
            {
                "phase_request_ids",
                "timed_request_bytes",
                "timed_response_bytes",
                *(
                    {"run_output_count"}
                    if deferred_completion
                    else {"run_output_commitments"}
                ),
            }
            if phased
            else set()
        ),
        *(
            {
                "runtime_binding",
                "warmup_preparation_output_sha256",
                "warmup_run_output_commitments",
                "warmup_output_sha256",
                *(
                    {"warmup_preload_output_sha256"}
                    if deferred_completion
                    else set()
                ),
            }
            if stable
            else set()
        ),
    }
    request_keys = {"request_id", "operation", "input_bytes", "input_sha256"}
    operation_codes = (
        {"ifft": OP_PRELOAD_IFFT, "fft": OP_PRELOAD_FFT}
        if phased
        else {"ifft": OP_PREPARED_IFFT, "fft": OP_PREPARED_FFT}
    )
    request_sets: dict[tuple[int, str], dict[str, Any]] = {}
    output_sets: dict[tuple[int, str], list[str]] = {}
    warmup_output_sets: dict[tuple[int, str], list[str]] = {}
    distinct_request_sets: set[tuple[str, ...]] = set()
    distinct_input_digests: set[str] = set()
    operation_samples: dict[str, dict[str, list[tuple[int, float]]]] = {
        side: {operation: [] for operation in operations}
        for side in ("baseline", "candidate")
    }
    combined_samples: dict[str, dict[int, float]] = {
        "baseline": {},
        "candidate": {},
    }
    for index, (event, expected_event) in enumerate(
        zip(events, expected, strict=True)
    ):
        phase, side, stream_id, request_seed, expected_sample, operation = (
            expected_event
        )
        if (
            not isinstance(event, dict)
            or set(event) != event_keys
            or event["event"] != index
            or event["sample_event"] != expected_sample
            or event["phase"] != phase
            or event["side"] != side
            or event["operation"] != operation
            or event["status"] != "COMPLETED"
            or not isinstance(event["reason"], str)
            or not isinstance(event["worker_sha256"], str)
            or SHA256_RE.fullmatch(event["worker_sha256"]) is None
            or not _is_finite_number(event["setup_seconds"])
            or event["setup_seconds"] < 0
            or event["preparation_output_sha256"]
            != hashlib.sha256(b"").hexdigest()
            or not _is_finite_number(event["wall_seconds"])
            or event["wall_seconds"] <= 0
            or event["timing_boundary"] != evidence["timing_boundary"]
            or event["worker_sha256"]
            != worker_bindings[side]["worker_sha256"]
            or event["setup_seconds"] + event["wall_seconds"]
            > protocol["wall_seconds"] + 1e-3
            or (
                phased
                and (
                    event["timed_request_bytes"] != 4
                    or event["timed_response_bytes"]
                    != (
                        4
                        if deferred_completion
                        else 4 + protocol["requests_per_sample"] * (8 + 32)
                    )
                )
            )
            or (
                stable
                and event["runtime_binding"]
                != campaign["measurement"]["cpu_affinity"]
            )
        ):
            raise CampaignError("retained paired oracle event is invalid")
        request_set = event["request_set"]
        requests = request_set.get("requests") if isinstance(request_set, dict) else None
        if (
            not isinstance(request_set, dict)
            or set(request_set)
            != {
                "salt",
                "input_layout",
                "requests",
                *({"warmup"} if stable else set()),
            }
            or not isinstance(request_set["salt"], str)
            or not request_set["salt"].isascii()
            or not request_set["salt"].isdigit()
            or request_set["input_layout"]
            != (
                "simd-lane-transposed" if operation == "fft" else "natural"
            )
            or not isinstance(requests, list)
            or len(requests) != protocol["requests_per_sample"]
            or any(
                not isinstance(request, dict)
                or set(request) != request_keys
                or not isinstance(request["request_id"], int)
                or isinstance(request["request_id"], bool)
                or request["request_id"] < 0
                or request["operation"] != operation_codes[operation]
                or request["input_bytes"]
                != 4 * (1 << protocol["measurement_log"])
                or not isinstance(request["input_sha256"], str)
                or SHA256_RE.fullmatch(request["input_sha256"]) is None
                for request in requests
            )
        ):
            raise CampaignError("retained paired oracle request set is invalid")
        if phased:
            phase_ids = event["phase_request_ids"]
            operation_index = operations.index(operation)
            request_base = (request_seed << 10) | (operation_index << 8)
            if stable:
                warmup_count = protocol["warmup_requests_per_sample"]
                measured_offset = 3 + warmup_count
                expected_phase_ids = {
                    "configure": [request_base],
                    "warmup_prepare": [request_base | 1],
                    "warmup_preload": [
                        request_base | (2 + request_index)
                        for request_index in range(warmup_count)
                    ],
                    "warmup_run": [request_base | (2 + warmup_count)],
                    "prepare": [request_base | measured_offset],
                    "preload": [
                        request_base
                        | (measured_offset + request_index + 1)
                        for request_index in range(
                            protocol["requests_per_sample"]
                        )
                    ],
                    "run": [
                        request_base
                        | (
                            measured_offset
                            + protocol["requests_per_sample"]
                            + 1
                        )
                    ],
                    "fetch": [
                        request_base
                        | (
                            measured_offset
                            + protocol["requests_per_sample"]
                            + 2
                            + request_index
                        )
                        for request_index in range(
                            protocol["requests_per_sample"]
                        )
                    ],
                }
            else:
                expected_preload_ids = [
                    request_base | (request_index + 1)
                    for request_index in range(protocol["requests_per_sample"])
                ]
                expected_phase_ids = {
                    "prepare": [request_base],
                    "preload": expected_preload_ids,
                    "run": [
                        request_base
                        | (protocol["requests_per_sample"] + 1)
                    ],
                    "fetch": [
                        request_base
                        | (
                            protocol["requests_per_sample"]
                            + 2
                            + request_index
                        )
                        for request_index in range(
                            protocol["requests_per_sample"]
                        )
                    ],
                }
            if phase_ids != expected_phase_ids:
                raise CampaignError(
                    "retained paired oracle phase request identities are invalid"
                )
        outputs = event["output_sha256"]
        if (
            not isinstance(outputs, list)
            or len(outputs) != protocol["requests_per_sample"]
            or any(
                not isinstance(value, str) or SHA256_RE.fullmatch(value) is None
                for value in outputs
            )
        ):
            raise CampaignError("retained paired oracle outputs are invalid")
        if phased:
            expected_output_bytes = 4 * (1 << protocol["measurement_log"])
            if deferred_completion:
                if event["run_output_count"] != protocol["requests_per_sample"]:
                    raise CampaignError(
                        "retained paired oracle run completion is invalid"
                    )
            else:
                commitments = event["run_output_commitments"]
                if (
                    not isinstance(commitments, list)
                    or len(commitments) != protocol["requests_per_sample"]
                    or any(
                        not isinstance(commitment, dict)
                        or set(commitment) != {"bytes", "sha256"}
                        or commitment["bytes"] != expected_output_bytes
                        or not isinstance(commitment["sha256"], str)
                        or SHA256_RE.fullmatch(commitment["sha256"]) is None
                        for commitment in commitments
                    )
                    or [commitment["sha256"] for commitment in commitments]
                    != outputs
                ):
                    raise CampaignError(
                        "retained paired oracle snapshot commitments are invalid"
                    )
        warmup_outputs: list[str] = []
        if stable:
            warmup = request_set["warmup"]
            warmup_requests = (
                warmup.get("requests") if isinstance(warmup, dict) else None
            )
            warmup_preload_outputs = (
                event["warmup_preload_output_sha256"]
                if deferred_completion
                else None
            )
            warmup_outputs = event["warmup_output_sha256"]
            warmup_commitments = event["warmup_run_output_commitments"]
            if (
                event["warmup_preparation_output_sha256"]
                != hashlib.sha256(b"").hexdigest()
                or (
                    deferred_completion
                    and (
                        not isinstance(warmup_preload_outputs, list)
                        or len(warmup_preload_outputs)
                        != protocol["warmup_requests_per_sample"]
                        or any(
                            value != hashlib.sha256(b"").hexdigest()
                            for value in warmup_preload_outputs
                        )
                    )
                )
                or not isinstance(warmup, dict)
                or set(warmup) != {"salt", "input_layout", "requests"}
                or not isinstance(warmup["salt"], str)
                or not warmup["salt"].isascii()
                or not warmup["salt"].isdigit()
                or warmup["input_layout"]
                != (
                    "simd-lane-transposed" if operation == "fft" else "natural"
                )
                or not isinstance(warmup_requests, list)
                or len(warmup_requests)
                != protocol["warmup_requests_per_sample"]
                or any(
                    not isinstance(request, dict)
                    or set(request) != request_keys
                    or type(request["request_id"]) is not int
                    or request["request_id"] < 0
                    or request["operation"] != operation_codes[operation]
                    or request["input_bytes"]
                    != 4 * (1 << protocol["measurement_log"])
                    or not isinstance(request["input_sha256"], str)
                    or SHA256_RE.fullmatch(request["input_sha256"]) is None
                    for request in warmup_requests
                )
                or not isinstance(warmup_outputs, list)
                or len(warmup_outputs)
                != protocol["warmup_requests_per_sample"]
                or any(
                    not isinstance(value, str)
                    or SHA256_RE.fullmatch(value) is None
                    for value in warmup_outputs
                )
                or not isinstance(warmup_commitments, list)
                or len(warmup_commitments)
                != protocol["warmup_requests_per_sample"]
                or any(
                    not isinstance(commitment, dict)
                    or set(commitment) != {"bytes", "sha256"}
                    or commitment["bytes"] != expected_output_bytes
                    or not isinstance(commitment["sha256"], str)
                    or SHA256_RE.fullmatch(commitment["sha256"]) is None
                    for commitment in warmup_commitments
                )
                or [
                    commitment["sha256"]
                    for commitment in warmup_commitments
                ]
                != warmup_outputs
            ):
                raise CampaignError(
                    "retained paired oracle warmup evidence is invalid"
                )
        key = (stream_id, operation)
        if key in request_sets:
            if (
                request_set != request_sets[key]
                or outputs != output_sets[key]
                or (stable and warmup_outputs != warmup_output_sets[key])
            ):
                raise CampaignError(
                    "paired oracle evidence does not reuse matching operation inputs"
                )
        else:
            operation_index = operations.index(operation)
            measured_offset = (
                3 + protocol["warmup_requests_per_sample"]
                if stable
                else 0
            )
            expected_ids = [
                (request_seed << 10)
                | (operation_index << 8)
                | (measured_offset + request_index + 1)
                for request_index in range(protocol["requests_per_sample"])
            ]
            salt_text = request_set["salt"]
            if len(salt_text) > 39 or (
                len(salt_text) > 1 and salt_text.startswith("0")
            ):
                raise CampaignError("retained paired oracle salt is not canonical")
            salt = _parse_canonical_oracle_salt(salt_text)
            digests = tuple(request["input_sha256"] for request in requests)
            regenerated_inputs = [
                generate_protocol_input(
                    protocol,
                    protocol["measurement_log"],
                    salt
                    + operation_index * protocol["requests_per_sample"]
                    + request_index,
                )
                for request_index in range(protocol["requests_per_sample"])
            ]
            if operation == "fft":
                regenerated_inputs = [
                    transpose_simd_lanes(
                        input_bytes, protocol["measurement_log"]
                    )
                    for input_bytes in regenerated_inputs
                ]
            regenerated = tuple(
                hashlib.sha256(input_bytes).hexdigest()
                for input_bytes in regenerated_inputs
            )
            if [request["request_id"] for request in requests] != expected_ids:
                raise CampaignError(
                    "retained paired oracle request identifiers are not canonical"
                )
            if salt >= 2**128:
                raise CampaignError("retained paired oracle salt is out of range")
            if digests != regenerated:
                raise CampaignError(
                    "retained paired oracle inputs do not match their canonical salt"
                )
            if digests in distinct_request_sets:
                raise CampaignError(
                    "retained paired oracle request set was reused across streams"
                )
            if stable and len(set(digests)) != len(digests):
                raise CampaignError(
                    "retained stable oracle request set contains duplicate inputs"
                )
            if stable and not set(digests).isdisjoint(distinct_input_digests):
                raise CampaignError(
                    "retained stable oracle input was reused across streams"
                )
            if request_inventory is not None and digests in request_inventory:
                raise CampaignError(
                    "retained paired oracle request set was reused across results"
                )
            distinct_request_sets.add(digests)
            distinct_input_digests.update(digests)
            if request_inventory is not None:
                request_inventory.add(digests)
            if stable:
                assert isinstance(warmup, dict)
                assert isinstance(warmup_requests, list)
                warmup_salt_text = warmup["salt"]
                if len(warmup_salt_text) > 39 or (
                    len(warmup_salt_text) > 1
                    and warmup_salt_text.startswith("0")
                ):
                    raise CampaignError(
                        "retained paired oracle warmup salt is not canonical"
                    )
                warmup_salt = _parse_canonical_oracle_salt(warmup_salt_text)
                warmup_digests = tuple(
                    request["input_sha256"] for request in warmup_requests
                )
                regenerated_warmup_inputs = [
                    generate_protocol_input(
                        protocol,
                        protocol["measurement_log"],
                        warmup_salt
                        + operation_index
                        * protocol["warmup_requests_per_sample"]
                        + request_index,
                    )
                    for request_index in range(
                        protocol["warmup_requests_per_sample"]
                    )
                ]
                if operation == "fft":
                    regenerated_warmup_inputs = [
                        transpose_simd_lanes(
                            input_bytes, protocol["measurement_log"]
                        )
                        for input_bytes in regenerated_warmup_inputs
                    ]
                regenerated_warmup = tuple(
                    hashlib.sha256(input_bytes).hexdigest()
                    for input_bytes in regenerated_warmup_inputs
                )
                expected_warmup_ids = [
                    (request_seed << 10)
                    | (operation_index << 8)
                    | (2 + request_index)
                    for request_index in range(
                        protocol["warmup_requests_per_sample"]
                    )
                ]
                if (
                    [request["request_id"] for request in warmup_requests]
                    != expected_warmup_ids
                    or warmup_salt >= 2**128
                    or warmup_salt == salt
                    or warmup_digests != regenerated_warmup
                    or warmup_digests in distinct_request_sets
                    or len(set(warmup_digests)) != len(warmup_digests)
                    or not set(warmup_digests).isdisjoint(
                        distinct_input_digests
                    )
                    or (
                        request_inventory is not None
                        and warmup_digests in request_inventory
                    )
                ):
                    raise CampaignError(
                        "retained paired oracle warmup set is not fresh and canonical"
                    )
                distinct_request_sets.add(warmup_digests)
                distinct_input_digests.update(warmup_digests)
                if request_inventory is not None:
                    request_inventory.add(warmup_digests)
            request_sets[key] = request_set
            output_sets[key] = outputs
            if stable:
                warmup_output_sets[key] = warmup_outputs
        containment = event["containment"]
        if not isinstance(containment, dict) or not isinstance(
            containment.get("claimed"), bool
        ):
            raise CampaignError("retained paired oracle containment is missing")
        if containment_requested == "cgroup-supervised" and (
            containment.get("kind") != "cgroup-supervised"
            or containment.get("claimed") is not True
            or containment.get("cleanup_verified") is not True
            or containment.get("workspace_removed") is not True
            or containment.get("accounting_started") is not True
            or containment.get("worker_main_exit_observed") is not True
            or containment.get("terminal_accounting_error") is not None
            or containment.get("limit_failure") is not None
        ):
            raise CampaignError(
                "retained paired oracle containment evidence is incomplete"
            )
        # The retained containment limit must equal the reviewed campaign
        # limit for every worker, including the candidate-labelled side.
        if service_qualified and (
            containment_requested != "cgroup-supervised"
            or containment.get("memory_bytes")
            != protocol["worker_memory_bytes"]
        ):
            raise CampaignError(
                "retained service-qualified worker memory contradicts campaign"
            )
        expected_cpu_affinity = campaign["measurement"].get("cpu_affinity")
        terminal_facts = containment.get("cgroup_terminal_facts")
        if expected_cpu_affinity is not None:
            if (
                containment.get("requested_cpu_affinity")
                != expected_cpu_affinity
                or not isinstance(terminal_facts, dict)
                or _parse_cpu_set(terminal_facts.get("cpuset_cpus_effective"))
                != expected_cpu_affinity
            ):
                raise CampaignError(
                    "retained paired oracle CPU affinity contradicts campaign"
                )
        if phased and containment_requested == "cgroup-supervised":
            timed_cpu = containment.get("timed_cpu_accounting")
            counter_names = {
                "cpu_usage_usec",
                "cpu_nr_periods",
                "cpu_nr_throttled",
                "cpu_throttled_usec",
            }
            # Timed CPU accounting invariant: every phased cgroup run binds
            # non-negative start/end counters to exact deltas and lifetime
            # totals, while its positive quota matches any campaign-owned CPU
            # capacity. Affinity only strengthens this invariant; it does not
            # decide whether interval accounting is mandatory.
            if (
                not isinstance(terminal_facts, dict)
                or not isinstance(timed_cpu, dict)
                or set(timed_cpu) != (
                    {"start", "end", "delta", "service_window"}
                    if service_qualified else {"start", "end", "delta"}
                )
                or any(
                    not isinstance(timed_cpu.get(point), dict)
                    or set(timed_cpu[point]) != counter_names
                    or any(
                        type(value) is not int or value < 0
                        for value in timed_cpu[point].values()
                    )
                    for point in ("start", "end", "delta")
                )
                or any(
                    type(terminal_facts.get(name)) is not int
                    or terminal_facts[name] < 0
                    or timed_cpu["end"][name] > terminal_facts[name]
                    or timed_cpu["end"][name] - timed_cpu["start"][name]
                    != timed_cpu["delta"][name]
                    for name in counter_names
                )
                or type(terminal_facts.get("cpu_quota_usec")) is not int
                or terminal_facts["cpu_quota_usec"] <= 0
                or type(terminal_facts.get("cpu_period_usec")) is not int
                or terminal_facts["cpu_period_usec"] <= 0
                or (
                    expected_cpu_affinity is not None
                    and terminal_facts["cpu_quota_usec"]
                    != (
                        len(expected_cpu_affinity)
                        + protocol.get("cpu_quota_headroom_slots", 0)
                    )
                    * terminal_facts["cpu_period_usec"]
                )
            ):
                raise CampaignError(
                    "retained timed CPU accounting contradicts the measured interval"
                )
            if service_qualified:
                # Both labels must carry an ordered parent-owned score window.
                # Only the baseline receives the ordinary participant floor.
                try:
                    _timed_cpu_service_metrics(
                        containment, event["wall_seconds"], expected_cpu_affinity
                    )
                except ValueError as exc:
                    raise CampaignError(
                        "retained service-qualified CPU window is invalid"
                    ) from exc
                service_failure = _baseline_timed_cpu_service_failure(
                    label=side,
                    phase=phase,
                    containment=containment,
                    wall_seconds=event["wall_seconds"],
                    cpu_affinity=expected_cpu_affinity,
                    minimum_timed_seconds=protocol[
                        "baseline_minimum_timed_seconds"
                    ],
                    minimum_utilization=campaign["measurement"][
                        "timed_cpu_service"
                    ]["minimum_baseline_utilization"],
                )
                if service_failure is not None:
                    raise CampaignError(
                        f"retained service-qualified event failed: {service_failure[1]}"
                    )
        if containment_requested == "process-group" and (
            containment.get("kind") != "process-group"
            or containment.get("claimed") is not False
        ):
            raise CampaignError(
                "retained paired oracle process-group evidence is invalid"
            )
        if phase == "measurement":
            value = (
                float(event["wall_seconds"])
                * 1_000_000_000.0
                / protocol["requests_per_sample"]
            )
            operation_samples[side][operation].append((expected_sample, value))
            combined_samples[side][expected_sample] = (
                combined_samples[side].get(expected_sample, 0.0) + value
            )
    for side in ("baseline", "candidate"):
        retained_combined = result["measurement"][f"{side}_samples"]
        observed_combined = [
            value for _, value in sorted(combined_samples[side].items())
        ]
        if len(observed_combined) != len(retained_combined) or any(
            not math.isclose(actual, retained, rel_tol=1e-12, abs_tol=0.0)
            for actual, retained in zip(
                observed_combined, retained_combined, strict=True
            )
        ):
            raise CampaignError(
                f"retained paired oracle {side} events contradict combined samples"
            )
        for operation in operations:
            retained_operation = result["measurement"]["operation_detail"][
                operation
            ][f"{side}_samples"]
            observed_operation = [
                value
                for _, value in sorted(operation_samples[side][operation])
            ]
            if len(observed_operation) != len(retained_operation) or any(
                not math.isclose(actual, retained, rel_tol=1e-12, abs_tol=0.0)
                for actual, retained in zip(
                    observed_operation, retained_operation, strict=True
                )
            ):
                raise CampaignError(
                    f"retained paired oracle {operation} events contradict samples"
                )
    expected_metric = (
        "oracle-worker:service-qualified-pinned-warm-preloaded-execution-ifft-plus-fft-log"
        if service_qualified
        else "oracle-worker:pinned-warm-preloaded-execution-ifft-plus-fft-log"
        if deferred_completion
        else "oracle-worker:pinned-warm-preloaded-ifft-plus-fft-log"
        if stable
        else "oracle-worker:preloaded-ifft-plus-fft-log"
        if phased
        else "oracle-worker:prepared-ifft-plus-fft-log"
    ) + f"{protocol['measurement_log']}"
    if result["measurement"]["metric"] != expected_metric:
        raise CampaignError("retained paired oracle evidence contradicts metric")


def _verify_oracle_measurement_artifact(
    result: dict[str, Any],
    campaign: dict[str, Any],
    verified: Sequence[tuple[dict[str, Any], bytes | None]],
    request_inventory: set[tuple[str, ...]] | None = None,
    expected_source_bindings: dict[str, str] | None = None,
) -> None:
    retained = [
        raw
        for artifact, raw in verified
        if artifact["kind"] == "oracle-worker-measurement-evidence"
    ]
    if len(retained) != 1 or retained[0] is None:
        raise CampaignError("oracle measurement must retain exactly one evidence record")
    try:
        evidence = json.loads(retained[0])
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise CampaignError("retained oracle measurement evidence is invalid") from exc
    protocol = campaign["oracle_protocol"]
    if "operations" in protocol:
        if not isinstance(evidence, dict):
            raise CampaignError("retained paired oracle evidence is invalid")
        if expected_source_bindings is None:
            raise CampaignError(
                "paired oracle replay is missing reconstructed source bindings"
            )
        _verify_paired_oracle_measurement_artifact(
            result,
            campaign,
            evidence,
            request_inventory,
            expected_source_bindings,
        )
        return
    expected_top = {
        "kind",
        "protocol_version",
        "measurement_log",
        "requests_per_sample",
        "containment_requested",
        "timing_boundary",
        "events",
    }
    protocol_version = (
        evidence.get("protocol_version") if isinstance(evidence, dict) else None
    )
    if (
        not isinstance(evidence, dict)
        or set(evidence) != expected_top
        or evidence["kind"] != "oracle-worker-measurement"
        or not isinstance(protocol_version, int)
        or isinstance(protocol_version, bool)
        or protocol_version != 2
        or evidence["measurement_log"] != protocol["measurement_log"]
        or evidence["requests_per_sample"] != protocol["requests_per_sample"]
        or not isinstance(evidence["containment_requested"], str)
        or not evidence["containment_requested"]
        or evidence["containment_requested"]
        != campaign.get("activation", {}).get(
            "containment_profile", evidence["containment_requested"]
        )
        or not isinstance(evidence["timing_boundary"], str)
        or not evidence["timing_boundary"]
        or not isinstance(evidence["events"], list)
    ):
        raise CampaignError("retained oracle measurement evidence contradicts campaign")

    warmups = campaign["measurement"]["warmup_runs"]
    expected: list[tuple[str, str, int, int]] = []
    stream = 0
    for warmup in range(warmups):
        seed_event = len(expected)
        order = (
            ("baseline", "candidate")
            if warmup % 2 == 0
            else ("candidate", "baseline")
        )
        expected.extend(("warmup", side, stream, seed_event) for side in order)
        stream += 1
    if campaign["measurement"].get("quiet_preflight") is True:
        blocks = (
            ("baseline", "candidate", "candidate", "baseline"),
            ("candidate", "baseline", "baseline", "candidate"),
            ("candidate", "baseline", "baseline", "candidate"),
            ("baseline", "candidate", "candidate", "baseline"),
        )
        for block in blocks:
            seed_event = len(expected)
            expected.extend(
                ("measurement", side, stream, seed_event) for side in block[:2]
            )
            stream += 1
            expected.extend(
                ("measurement", side, stream, seed_event + 1)
                for side in block[2:]
            )
            stream += 1
    else:
        for pair in range(campaign["measurement"]["pairs"]):
            seed_event = len(expected)
            order = (
                ("baseline", "candidate")
                if pair % 2 == 0
                else ("candidate", "baseline")
            )
            expected.extend(
                ("measurement", side, stream, seed_event) for side in order
            )
            stream += 1
    events = evidence["events"]
    if len(events) != len(expected):
        raise CampaignError("retained oracle event count contradicts measurement schedule")

    request_sets: dict[int, dict[str, Any]] = {}
    output_sets: dict[int, list[str]] = {}
    distinct_request_sets: set[tuple[str, ...]] = set()
    samples: dict[str, list[float]] = {"baseline": [], "candidate": []}
    event_keys = {
        "event",
        "phase",
        "side",
        "request_set",
        "worker_sha256",
        "status",
        "reason",
        "wall_seconds",
        "output_sha256",
        "containment",
        "timing_boundary",
    }
    request_keys = {"request_id", "operation", "input_bytes", "input_sha256"}
    for index, (event, (phase, side, stream_id, seed_event)) in enumerate(
        zip(events, expected, strict=True)
    ):
        if (
            not isinstance(event, dict)
            or set(event) != event_keys
            or event["event"] != index
            or event["phase"] != phase
            or event["side"] != side
            or not isinstance(event["worker_sha256"], str)
            or SHA256_RE.fullmatch(event["worker_sha256"]) is None
            or event["status"] != "COMPLETED"
            or not isinstance(event["reason"], str)
            or not _is_finite_number(event["wall_seconds"])
            or event["wall_seconds"] <= 0
            or event["timing_boundary"] != evidence["timing_boundary"]
        ):
            raise CampaignError("retained oracle event is invalid")
        request_set = event["request_set"]
        requests = request_set.get("requests") if isinstance(request_set, dict) else None
        if (
            not isinstance(request_set, dict)
            or set(request_set) != {"salt", "requests"}
            or not isinstance(request_set["salt"], str)
            or not request_set["salt"].isascii()
            or not request_set["salt"].isdigit()
            or not isinstance(requests, list)
            or len(requests) != protocol["requests_per_sample"]
            or any(
                not isinstance(request, dict)
                or set(request) != request_keys
                or not isinstance(request["request_id"], int)
                or isinstance(request["request_id"], bool)
                or request["request_id"] < 0
                or request["operation"] != OP_IFFT
                or not isinstance(request["input_bytes"], int)
                or isinstance(request["input_bytes"], bool)
                or request["input_bytes"] <= 0
                or not isinstance(request["input_sha256"], str)
                or SHA256_RE.fullmatch(request["input_sha256"]) is None
                for request in requests
            )
        ):
            raise CampaignError("retained oracle request set is invalid")
        outputs = event["output_sha256"]
        if (
            not isinstance(outputs, list)
            or len(outputs) != protocol["requests_per_sample"]
            or any(
                not isinstance(value, str) or SHA256_RE.fullmatch(value) is None
                for value in outputs
            )
        ):
            raise CampaignError("retained oracle outputs are invalid")
        if stream_id in request_sets:
            if request_set != request_sets[stream_id] or outputs != output_sets[stream_id]:
                raise CampaignError("paired oracle evidence does not use matching inputs and outputs")
        else:
            expected_request_ids = [
                (seed_event << 8) | request_index
                for request_index in range(protocol["requests_per_sample"])
            ]
            observed_request_ids = [request["request_id"] for request in requests]
            expected_input_bytes = 4 * (1 << protocol["measurement_log"])
            input_digests = tuple(request["input_sha256"] for request in requests)
            salt_text = request_set["salt"]
            if (
                len(salt_text) > 39
                or (len(salt_text) > 1 and salt_text.startswith("0"))
            ):
                raise CampaignError(
                    "retained oracle request set is not fresh and canonical"
                )
            salt = _parse_canonical_oracle_salt(salt_text)
            regenerated_digests = tuple(
                hashlib.sha256(
                    generate_protocol_input(
                        protocol, protocol["measurement_log"], salt + request_index
                    )
                ).hexdigest()
                for request_index in range(protocol["requests_per_sample"])
            )
            if (
                observed_request_ids != expected_request_ids
                or any(request["input_bytes"] != expected_input_bytes for request in requests)
                or len(set(input_digests)) != len(input_digests)
                or input_digests in distinct_request_sets
                or (
                    request_inventory is not None
                    and input_digests in request_inventory
                )
                or salt >= 2**128
                or input_digests != regenerated_digests
            ):
                raise CampaignError("retained oracle request set is not fresh and canonical")
            distinct_request_sets.add(input_digests)
            if request_inventory is not None:
                request_inventory.add(input_digests)
            request_sets[stream_id] = request_set
            output_sets[stream_id] = outputs
        containment = event["containment"]
        if not isinstance(containment, dict) or not isinstance(
            containment.get("claimed"), bool
        ):
            raise CampaignError("retained oracle containment evidence is missing")
        if evidence["containment_requested"] == "cgroup-supervised" and (
            containment.get("kind") != "cgroup-supervised"
            or containment.get("claimed") is not True
            or containment.get("cleanup_verified") is not True
            or containment.get("workspace_removed") is not True
            or containment.get("accounting_started") is not True
            or containment.get("worker_main_exit_observed") is not True
            or containment.get("terminal_accounting_error") is not None
            or containment.get("limit_failure") is not None
        ):
            raise CampaignError("retained cgroup containment evidence is incomplete")
        if phase == "measurement":
            samples[side].append(
                float(event["wall_seconds"])
                * 1_000_000_000.0
                / protocol["requests_per_sample"]
            )
    for side in ("baseline", "candidate"):
        observed = samples[side]
        retained_samples = result["measurement"][f"{side}_samples"]
        if len(observed) != len(retained_samples) or any(
            not math.isclose(actual, retained, rel_tol=1e-12, abs_tol=0.0)
            for actual, retained in zip(observed, retained_samples, strict=True)
        ):
            raise CampaignError(f"retained oracle {side} events contradict samples")
    expected_metric = f"oracle-worker:simd-ifft-log{protocol['measurement_log']}"
    if result["measurement"]["metric"] != expected_metric:
        raise CampaignError("retained oracle evidence contradicts metric identity")


def append_result(path: Path, result: dict[str, Any]) -> None:
    validate_result(result)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        handle.write(canonical_json_bytes(result).decode("ascii"))
        handle.flush()
        os.fsync(handle.fileno())
        fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def load_results(
    path: Path, *, campaign: dict[str, Any] | None = None
) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    results: list[dict[str, Any]] = []
    attempt_ids: set[str] = set()
    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            raw = json.loads(line)
            if campaign is not None:
                selected = select_campaign_rows([raw], campaign)
                if not selected:
                    continue
            result = validate_result(raw)
            if result["attempt_id"] in attempt_ids:
                raise CampaignError(f"duplicate attempt_id: {result['attempt_id']}")
            attempt_ids.add(result["attempt_id"])
            results.append(result)
        except (CampaignError, json.JSONDecodeError) as exc:
            raise CampaignError(f"invalid result at {path}:{line_number}: {exc}") from exc
    return results


def make_base_result(
    campaign: dict[str, Any], candidate_id: str, agent_id: str, agent_model: str,
    patch_digest: str, lab_root: Path,
) -> dict[str, Any]:
    return {
        "schema_version": RESULT_SCHEMA_VERSION,
        "attempt_id": str(uuid.uuid4()),
        "created_at": dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z"),
        "campaign_id": campaign["campaign_id"],
        "campaign_digest": sha256_bytes(canonical_json_bytes(campaign)),
        "candidate_id": candidate_id,
        "edit_policy_version": campaign.get("edit_policy_version", "unversioned"),
        "edit_policy_digest": edit_policy_digest(campaign),
        "agent_id": agent_id,
        "agent_model": agent_model,
        "patch_digest": patch_digest,
        "status": "INFRASTRUCTURE_FAILED",
        "reason_code": "ATTEMPT_NOT_COMPLETED",
        "evidence_class": "MEASURED_ATTEMPT",
        "changed_paths": [],
        "gates": [],
        "measurement": None,
        "provenance": None,
        "host": host_facts(),
        "tools": {},
        "runner": runner_identity(
            lab_root,
            oracle_runner_identity_files(campaign)
            if "oracle" in campaign["commands"]
            else RUNNER_IDENTITY_FILES,
        ),
        "artifacts": [],
        "record_digest": "",
    }


def finalize_result(result: dict[str, Any], status: str, reason_code: str) -> dict[str, Any]:
    if status not in ALLOWED_STATUSES:
        raise CampaignError(f"unsupported terminal status: {status}")
    if not reason_code_allowed(status, reason_code):
        raise CampaignError(f"unsupported terminal reason code: {reason_code}")
    result["status"] = status
    result["reason_code"] = reason_code
    result["record_digest"] = result_digest(result)
    return result


def _measurement_preflight(
    root: Path,
    *,
    max_load_1m: float = 10.0,
    observation_timeout_seconds: float = 5.0,
    monotonic: Any = None,
) -> dict[str, Any]:
    """Quiet-host gate before each measurement block (typed skip, never silent)."""
    clock = monotonic or time.monotonic
    deadline = clock() + observation_timeout_seconds

    def remaining_timeout() -> float:
        remaining = deadline - clock()
        if remaining <= 0:
            raise subprocess.TimeoutExpired("host observation", observation_timeout_seconds)
        return remaining

    try:
        full = subprocess.run(
            ["ps", "-axo", "pcpu,command"],
            capture_output=True,
            text=True,
            timeout=remaining_timeout(),
            check=True,
        ).stdout
        load = subprocess.run(
            ["uptime"],
            capture_output=True,
            text=True,
            timeout=remaining_timeout(),
            check=True,
        ).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return {
            "quiet": False,
            "detail": "host observation unavailable",
            "load_1m": 999.0,
            "builder_processes": 1,
        }
    builders = [
        line for line in full.splitlines()
        if any(token in line for token in ("rustc", "cargo bench", "cargo test", "cargo build"))
        and "ZCode" not in line
        and "_measurement_preflight" not in line
    ]
    match = re.search(r"load averages?: ([\d.]+)", load)
    one_min = float(match.group(1)) if match else 999.0
    return {
        "quiet": one_min <= max_load_1m and not builders,
        "detail": f"1-min load {one_min}, builder processes {len(builders)}",
        "load_1m": one_min,
        "builder_processes": len(builders),
    }


def _parse_cpu_set(value: Any) -> list[int] | None:
    """Parse the canonical Linux cpuset form retained by the cgroup."""
    if not isinstance(value, str) or not value:
        return None
    cpus: list[int] = []
    try:
        for part in value.split(","):
            if "-" in part:
                start_text, end_text = part.split("-", 1)
                start, end = int(start_text), int(end_text)
                if start > end:
                    return None
                cpus.extend(range(start, end + 1))
            else:
                cpus.append(int(part))
    except ValueError:
        return None
    return sorted(set(cpus)) if cpus and len(cpus) == len(set(cpus)) else None


def _wait_for_measurement_quiet(
    root: Path,
    policy: dict[str, Any],
    *,
    observe: Any = None,
    sleep: Any = None,
    monotonic: Any = None,
) -> dict[str, Any]:
    """Wait under a frozen bound until the post-build host is consistently quiet."""
    observer = observe or _measurement_preflight
    sleeper = sleep or time.sleep
    clock = monotonic or time.monotonic
    started = clock()
    deadline = started + policy["settle_timeout_seconds"]
    required = policy["required_consecutive_observations"]
    retain_offsets = policy.get("settle_before_each_block", False)
    consecutive = 0
    observations: list[dict[str, Any]] = []
    while True:
        before_observation = clock()
        remaining = deadline - before_observation
        if remaining <= 0:
            return {
                "quiet": False,
                "elapsed_seconds": before_observation - started,
                "observations": observations,
            }
        observed = observer(
            root,
            max_load_1m=policy["max_load_1m"],
            observation_timeout_seconds=min(
                float(policy["poll_interval_seconds"]), remaining
            ),
        )
        consecutive = consecutive + 1 if observed["quiet"] else 0
        now = clock()
        observation = {
            "load_1m": observed["load_1m"],
            "builder_processes": observed["builder_processes"],
            "quiet": observed["quiet"],
        }
        if retain_offsets:
            observation["elapsed_seconds"] = now - started
        observations.append(observation)
        if now > deadline:
            return {
                "quiet": False,
                "elapsed_seconds": now - started,
                "observations": observations,
            }
        if consecutive >= required:
            return {
                "quiet": True,
                "elapsed_seconds": now - started,
                "observations": observations,
            }
        if now == deadline:
            return {
                "quiet": False,
                "elapsed_seconds": now - started,
                "observations": observations,
            }
        sleeper(min(policy["poll_interval_seconds"], max(0.0, deadline - now)))


def _measurement_block_preflight(
    root: Path,
    quiet_host: dict[str, Any] | None,
) -> dict[str, Any]:
    """Observe once for legacy campaigns or settle after prior measured work."""
    if quiet_host is None or not quiet_host.get("settle_before_each_block", False):
        return _measurement_preflight(
            root,
            max_load_1m=(
                quiet_host["max_load_1m"] if quiet_host is not None else 10.0
            ),
        )
    settled = _wait_for_measurement_quiet(root, quiet_host)
    observations = settled["observations"]
    final = (
        observations[-1]
        if observations
        else {"load_1m": 999.0, "builder_processes": 1, "quiet": False}
    )
    return {
        "quiet": settled["quiet"],
        "detail": (
            f"settled for {settled['elapsed_seconds']:.3f}s; "
            f"1-min load {final['load_1m']}, "
            f"builder processes {final['builder_processes']}"
        ),
        "load_1m": final["load_1m"],
        "builder_processes": final["builder_processes"],
        "max_load_1m": quiet_host["max_load_1m"],
        "required_consecutive_observations": quiet_host[
            "required_consecutive_observations"
        ],
        "elapsed_seconds": settled["elapsed_seconds"],
        "observations": observations,
    }


def _record_passing_measurement_preflight(
    result: dict[str, Any], gate: dict[str, Any], block_index: int
) -> None:
    """Retain the observed facts behind each successful quiet-host decision."""
    retained = {
            "name": "measurement-preflight",
            "outcome": "passed",
            "detail": gate["detail"],
            "block": block_index,
        }
    for key in (
        "load_1m",
        "builder_processes",
        "max_load_1m",
        "required_consecutive_observations",
        "elapsed_seconds",
        "observations",
    ):
        if key in gate:
            retained[key] = gate[key]
    result["gates"].append(retained)


def _validate_settle_evidence(
    gate: dict[str, Any],
    quiet_host: dict[str, Any],
    *,
    label: str,
    expect_quiet: bool,
    require_summary: bool,
) -> None:
    """Validate the timing and observations behind one bounded settle decision."""
    required = quiet_host["required_consecutive_observations"]
    timeout = quiet_host["settle_timeout_seconds"]
    poll = quiet_host["poll_interval_seconds"]
    observations = gate.get("observations")
    elapsed = gate.get("elapsed_seconds")
    if (
        gate.get("max_load_1m") != quiet_host["max_load_1m"]
        or gate.get("required_consecutive_observations") != required
        or not _is_finite_number(elapsed)
        or elapsed < 0
        or not isinstance(observations, list)
        or (expect_quiet and len(observations) < required)
    ):
        raise CampaignError(f"{label} settle gate is invalid")
    if expect_quiet:
        if elapsed > timeout:
            raise CampaignError(f"{label} settle gate is invalid")
    elif elapsed < timeout or elapsed > timeout + poll:
        raise CampaignError(f"{label} settle gate is invalid")

    timed = quiet_host.get("settle_before_each_block", False)
    expected_keys = {"load_1m", "builder_processes", "quiet"}
    if timed:
        expected_keys.add("elapsed_seconds")
    offsets: list[float] = []
    for observation in observations:
        if (
            not isinstance(observation, dict)
            or set(observation) != expected_keys
            or not _is_finite_number(observation.get("load_1m"))
            or observation["load_1m"] < 0
            or type(observation.get("builder_processes")) is not int
            or observation["builder_processes"] < 0
            or type(observation.get("quiet")) is not bool
            or observation["quiet"]
            != (
                observation["load_1m"] <= quiet_host["max_load_1m"]
                and observation["builder_processes"] == 0
            )
        ):
            raise CampaignError(f"{label} settle observations are invalid")
        if timed:
            offset = observation["elapsed_seconds"]
            if not _is_finite_number(offset) or offset < 0 or offset > elapsed:
                raise CampaignError(f"{label} settle observations are invalid")
            offsets.append(float(offset))
    if timed:
        if len(observations) > math.floor(timeout / poll) + 1:
            raise CampaignError(f"{label} settle observations are invalid")
        if any(
            later - earlier + 1e-9 < poll
            for earlier, later in zip(offsets, offsets[1:])
        ):
            raise CampaignError(f"{label} settle observations are invalid")
        if expect_quiet and (not offsets or not math.isclose(offsets[-1], elapsed)):
            raise CampaignError(f"{label} settle observations are invalid")
    quiet_tail = (
        len(observations) >= required
        and all(observation["quiet"] for observation in observations[-required:])
    )
    if quiet_tail is not expect_quiet:
        raise CampaignError(f"{label} settle observations are invalid")
    if require_summary:
        if not observations:
            raise CampaignError(f"{label} settle observations are invalid")
        final = observations[-1]
        if (
            gate.get("load_1m") != final["load_1m"]
            or gate.get("builder_processes") != final["builder_processes"]
        ):
            raise CampaignError(f"{label} settle summary is invalid")


def _v3_measurement_preflights(gates: Any) -> list[dict[str, Any]]:
    if not isinstance(gates, list):
        raise CampaignError("v3 measurement preflight records are invalid")
    return [
        gate
        for gate in gates
        if isinstance(gate, dict) and gate.get("name") == "measurement-preflight"
    ]


def _validate_v3_preflight_record(
    gate: dict[str, Any], *, expected_block: int, expected_outcome: str
) -> None:
    if (
        gate.get("outcome") != expected_outcome
        or gate.get("block") != expected_block
        or isinstance(gate.get("block"), bool)
        or not isinstance(gate.get("detail"), str)
        or not gate["detail"]
    ):
        raise CampaignError("v3 measurement preflight record is invalid")


def _validate_quiet_preflight_summary(
    gate: dict[str, Any], quiet_host: dict[str, Any], *, expect_quiet: bool
) -> None:
    load = gate.get("load_1m")
    builders = gate.get("builder_processes")
    if (
        not _is_finite_number(load)
        or load < 0
        or type(builders) is not int
        or builders < 0
        or ((load <= quiet_host["max_load_1m"] and builders == 0) is not expect_quiet)
    ):
        raise CampaignError("measurement preflight observations are invalid")


def validate_v3_measurement_preflights(
    gates: Any, quiet_host: dict[str, Any] | None = None
) -> None:
    """Require one factual passing quiet-host record for each mirrored block."""
    preflights = _v3_measurement_preflights(gates)
    if len(preflights) != 4:
        raise CampaignError("v3 result lacks four measurement preflights")
    for block, gate in enumerate(preflights):
        _validate_v3_preflight_record(
            gate, expected_block=block, expected_outcome="passed"
        )
    if quiet_host is None:
        return
    for gate in preflights:
        _validate_quiet_preflight_summary(gate, quiet_host, expect_quiet=True)
        if quiet_host.get("settle_before_each_block", False):
            _validate_settle_evidence(
                gate,
                quiet_host,
                label="measurement preflight",
                expect_quiet=True,
                require_summary=True,
            )
    settle = [
        gate
        for gate in gates
        if isinstance(gate, dict) and gate.get("name") == "measurement-settle"
    ]
    if len(settle) != 1:
        raise CampaignError("CPU-pinned result lacks one measurement settle gate")
    settle_gate = settle[0]
    if settle_gate.get("outcome") != "passed":
        raise CampaignError("measurement settle gate is invalid")
    _validate_settle_evidence(
        settle_gate,
        quiet_host,
        label="measurement",
        expect_quiet=True,
        require_summary=False,
    )


def validate_v3_noisy_host_preflights(
    gates: Any, quiet_host: dict[str, Any] | None
) -> None:
    """Validate the exact quiet-host decision that stopped a v3 measurement."""
    if quiet_host is None or not isinstance(gates, list):
        raise CampaignError("NOISY_HOST result lacks a quiet-host policy")
    settle = [
        gate
        for gate in gates
        if isinstance(gate, dict) and gate.get("name") == "measurement-settle"
    ]
    if len(settle) != 1:
        raise CampaignError("NOISY_HOST result lacks one measurement settle gate")
    preflights = _v3_measurement_preflights(gates)
    settle_gate = settle[0]
    if settle_gate.get("outcome") == "infrastructure_failed":
        if preflights:
            raise CampaignError("failed initial settle cannot carry block preflights")
        _validate_settle_evidence(
            settle_gate,
            quiet_host,
            label="measurement",
            expect_quiet=False,
            require_summary=False,
        )
        return
    if settle_gate.get("outcome") != "passed" or len(preflights) not in range(1, 5):
        raise CampaignError("NOISY_HOST measurement gates are invalid")
    _validate_settle_evidence(
        settle_gate,
        quiet_host,
        label="measurement",
        expect_quiet=True,
        require_summary=False,
    )
    for block, gate in enumerate(preflights):
        failed = block == len(preflights) - 1
        _validate_v3_preflight_record(
            gate,
            expected_block=block,
            expected_outcome="infrastructure_failed" if failed else "passed",
        )
        _validate_quiet_preflight_summary(
            gate, quiet_host, expect_quiet=not failed
        )
        if quiet_host.get("settle_before_each_block", False):
            _validate_settle_evidence(
                gate,
                quiet_host,
                label="measurement preflight",
                expect_quiet=not failed,
                require_summary=True,
            )


def run_candidate(
    *,
    campaign_path: Path,
    source: Path,
    patch_path: Path,
    candidate_id: str,
    agent_id: str,
    agent_model: str,
    results_path: Path,
    artifacts_root: Path,
    lab_root: Path,
    candidate_command_executor: Callable[..., CommandResult] | None = None,
    candidate_workspace_path: Path | None = None,
    _hosted_identity_capability: object | None = None,
) -> dict[str, Any]:
    """Run an ordinary candidate; inactive campaigns always require activation."""
    # Hosted-identity invariant (internal #272): the hosted-agent namespace belongs to
    # the hosted evaluator runner alone. Any other caller using it could make
    # an owner-assigned reproduction look participant-requested (or the
    # reverse), so it is refused before any work; the runner must present the
    # capability and a canonical hosted id.
    hosted = _hosted_identity_capability is _HOSTED_IDENTITY_CAPABILITY
    if reserved_hosted_agent_id(agent_id) and not hosted:
        raise CampaignError("hosted-agent ids are reserved for the hosted evaluator")
    if hosted and HOSTED_AGENT_RE.fullmatch(agent_id) is None:
        raise CampaignError("hosted evaluator runs require a canonical hosted-agent id")
    return _run_candidate_impl(
        campaign_path=campaign_path,
        source=source,
        patch_path=patch_path,
        candidate_id=candidate_id,
        agent_id=agent_id,
        agent_model=agent_model,
        results_path=results_path,
        artifacts_root=artifacts_root,
        lab_root=lab_root,
        _candidate_command_executor=candidate_command_executor,
        _candidate_workspace_path=candidate_workspace_path,
    )


def run_calibration_candidate(
    *,
    campaign_path: Path,
    source: Path,
    patch_path: Path,
    session_id: str,
    results_path: Path,
    artifacts_root: Path,
    lab_root: Path,
    public_key_path: Path,
    workspace_path: Path | None = None,
) -> dict[str, Any]:
    """Enforce the calibration patch-identity invariant before execution.

    Only the exact evaluator-generated no-change bytes cross into the private
    runner. The caller-controlled path is read once and is never reopened.
    """
    from .campaign_freeze import _no_change_patch

    expected_patch = _no_change_patch(source.resolve())
    actual_patch = patch_path.read_bytes()
    if not hmac.compare_digest(actual_patch, expected_patch):
        raise CampaignError(
            "calibration requires the exact evaluator-owned no-change patch"
        )
    return _run_candidate_impl(
        campaign_path=campaign_path,
        source=source,
        patch_path=None,
        candidate_id=f"calibration-{session_id}",
        agent_id="evaluator-calibration",
        agent_model="evaluator-owned no-change",
        results_path=results_path,
        artifacts_root=artifacts_root,
        lab_root=lab_root,
        _calibration_patch_data=actual_patch,
        _calibration_public_key_path=public_key_path,
        _calibration_workspace_path=(
            workspace_path
            if workspace_path is not None
            else campaign_path.resolve().parent / ".calibration-workspace"
        ),
        _calibration_capability=_CALIBRATION_CAPABILITY,
    )


_CALIBRATION_CAPABILITY = object()
_HOSTED_IDENTITY_CAPABILITY = object()


def _oracle_measurement_target(
    root: Path, label: str, calibration_capability: object | None
) -> Path:
    """Select the worker timed for one logical side of a paired measurement."""
    if label not in {"baseline", "candidate"}:
        raise CampaignError("oracle measurement side is invalid")
    # Host A/A calibration measures scheduler and host noise. It must therefore
    # execute one byte-identical evaluator binary under both logical labels.
    # The candidate worker is still built and checked by the oracle before this
    # point; ordinary candidate measurements never hold this private capability.
    timed_label = (
        "baseline"
        if calibration_capability is _CALIBRATION_CAPABILITY
        else label
    )
    return root / f"{timed_label}-target"


def _source_binding_for_timed_worker(
    timed_worker: str,
    *,
    baseline: str,
    candidate: str,
) -> str:
    """Bind evidence to the source that produced the executable on the clock."""
    if timed_worker == "baseline":
        return baseline
    if timed_worker == "candidate":
        return candidate
    raise CampaignError("oracle timed worker identity is invalid")


def _oracle_measurement_failure(
    *,
    logical_label: str,
    timed_worker: str,
    status: str,
    reason: str,
    response_statuses: Sequence[int],
    limit_failure: object | None,
) -> tuple[str, str, str] | None:
    """Attribute a timed-worker failure to its physical trust boundary."""
    evaluator_worker = timed_worker == "baseline"
    if status != "COMPLETED":
        if evaluator_worker:
            return (
                "INFRASTRUCTURE_FAILED",
                "ORACLE_REFERENCE_WORKER_FAILURE",
                f"baseline oracle worker {status}: {reason}",
            )
        if status == "INFRASTRUCTURE_FAILED":
            return (
                "INFRASTRUCTURE_FAILED",
                "ORACLE_RESOURCE_LIMIT"
                if limit_failure is not None
                else "ORACLE_WORKER_INFRASTRUCTURE",
                f"candidate oracle worker {status}: {reason}",
            )
        return (
            "REJECTED",
            "ORACLE_WORKER_PROTOCOL",
            f"candidate oracle worker {status}: {reason}",
        )
    if any(response_status != 0 for response_status in response_statuses):
        return (
            "INFRASTRUCTURE_FAILED" if evaluator_worker else "REJECTED",
            "ORACLE_REFERENCE_WORKER_FAILURE"
            if evaluator_worker
            else "ORACLE_WORKER_ERROR",
            f"{timed_worker} oracle worker returned a nonzero response status"
            f" under logical side {logical_label}",
        )
    return None


def _run_candidate_impl(
    *,
    campaign_path: Path,
    source: Path,
    patch_path: Path | None,
    candidate_id: str,
    agent_id: str,
    agent_model: str,
    results_path: Path,
    artifacts_root: Path,
    lab_root: Path,
    _calibration_patch_data: bytes | None = None,
    _calibration_public_key_path: Path | None = None,
    _calibration_workspace_path: Path | None = None,
    _calibration_capability: object | None = None,
    _candidate_command_executor: Callable[..., CommandResult] | None = None,
    _candidate_workspace_path: Path | None = None,
) -> dict[str, Any]:
    if _candidate_workspace_path is not None and _candidate_command_executor is None:
        raise CampaignError(
            "candidate workspace requires command containment"
        )
    if not SAFE_ID_RE.fullmatch(candidate_id):
        raise CampaignError("candidate_id must be a safe identifier")
    if not SAFE_ID_RE.fullmatch(agent_id):
        raise CampaignError("agent_id must be a safe identifier")
    if AGENT_MODEL_RE.fullmatch(agent_model) is None:
        raise CampaignError("agent_model must be a bounded self-reported model string")
    campaign = validate_campaign(load_json(campaign_path))
    _require_campaign_execution_ready(campaign)
    # Keep this paired with validate_campaign's activation invariant: inactive
    # campaigns may be inspected but must never emit ordinary attempt states.
    activation_binding: tuple[dict[str, Any], bytes] | None = None
    if campaign.get("activation", {}).get("state") == "CALIBRATION_REQUIRED":
        from .campaign_freeze import (
            require_calibration_authority,
            require_linux_x86_activation,
        )

        if _calibration_capability is _CALIBRATION_CAPABILITY:
            if (
                patch_path is not None
                or not isinstance(_calibration_patch_data, bytes)
                or not isinstance(_calibration_workspace_path, Path)
            ):
                raise CampaignError("calibration patch bytes are invalid")
            require_calibration_authority(
                campaign_path,
                campaign,
                public_key_path=_calibration_public_key_path,
                preview_result=(
                    candidate_id == "calibration-linux-x86-preview-01"
                ),
            )
        else:
            if (
                _calibration_patch_data is not None
                or _calibration_workspace_path is not None
                or patch_path is None
            ):
                raise CampaignError("ordinary candidate patch input is invalid")
            activation_binding = require_linux_x86_activation(
                campaign_path, campaign, source=source
            )
    elif (
        _calibration_patch_data is not None
        or _calibration_workspace_path is not None
        or patch_path is None
    ):
        raise CampaignError("ordinary candidate patch input is invalid")
    patch_data = (
        _calibration_patch_data
        if _calibration_capability is _CALIBRATION_CAPABILITY
        else patch_path.read_bytes()
    )
    if len(patch_data) > MAX_CANDIDATE_PATCH_BYTES:
        raise CampaignError("patch must be at most 10 MB")
    patch_digest = sha256_bytes(patch_data)
    result = make_base_result(campaign, candidate_id, agent_id, agent_model, patch_digest, lab_root)
    attempt_dir = artifacts_root / result["attempt_id"]
    attempt_dir.mkdir(parents=True, exist_ok=False)
    retained_patch = attempt_dir / "candidate.patch"
    retained_patch.write_bytes(patch_data)
    result["artifacts"].append({"kind": "patch", "path": str(retained_patch.relative_to(artifacts_root)), "sha256": patch_digest})

    def finish(status: str, reason: str) -> dict[str, Any]:
        # Invariant: an opened measurement window always closes - a terminal failure mid
        # measurement retains its window honestly instead of being dropped by validation.
        provenance = result["provenance"]
        if (
            isinstance(provenance, dict)
            and provenance.get("measurement_state") == "MEASURED"
            and provenance.get("measurement_completed_at") is None
        ):
            provenance["measurement_completed_at"] = (
                dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z")
            )
        try:
            runner_unchanged = runner_identity(
                lab_root,
                oracle_runner_identity_files(campaign)
                if "oracle" in campaign["commands"]
                else RUNNER_IDENTITY_FILES,
            ) == result["runner"]
        except (InfrastructureError, OSError):
            runner_unchanged = False
        if not runner_unchanged:
            result["gates"].append({"name": "runner-identity", "outcome": "infrastructure_failed"})
            result["measurement"] = None
            status = "INFRASTRUCTURE_FAILED"
            reason = "RUNNER_IDENTITY_CHANGED"
        if result["tools"] and not tool_identities_unchanged(result["tools"]):
            result["gates"].append({"name": "tool-identity", "outcome": "infrastructure_failed"})
            result["measurement"] = None
            status = "INFRASTRUCTURE_FAILED"
            reason = "TOOL_IDENTITY_CHANGED"
        if activation_binding is not None:
            initial_decision, _initial_public_pem = activation_binding
            try:
                from .campaign_freeze import require_linux_x86_activation

                final_decision, final_public_pem = require_linux_x86_activation(
                    campaign_path, campaign, source=source
                )
                if not hmac.compare_digest(
                    initial_decision["decision_digest"],
                    final_decision["decision_digest"],
                ):
                    raise CampaignError("campaign activation decision changed during evaluation")
                retained_decision = attempt_dir / "activation-decision.json"
                retained_public_key = attempt_dir / "activation-public-key.pem"
                retained_decision.write_bytes(canonical_json_bytes(final_decision))
                retained_public_key.write_bytes(final_public_pem)
                result["artifacts"].extend(
                    [
                        {
                            "kind": "activation-decision",
                            "path": str(retained_decision.relative_to(artifacts_root)),
                            "sha256": sha256_file(retained_decision),
                        },
                        {
                            "kind": "activation-public-key",
                            "path": str(retained_public_key.relative_to(artifacts_root)),
                            "sha256": sha256_file(retained_public_key),
                        },
                    ]
                )
                result["gates"].append(
                    {
                        "name": "activation-authorization",
                        "outcome": "passed",
                        "decision_digest": final_decision["decision_digest"],
                    }
                )
            except (CampaignError, InfrastructureError, OSError, ValueError):
                result["gates"].append(
                    {
                        "name": "activation-authorization",
                        "outcome": "infrastructure_failed",
                    }
                )
                result["measurement"] = None
                status = "INFRASTRUCTURE_FAILED"
                reason = "ACTIVATION_AUTHORIZATION_CHANGED"
        final = finalize_result(result, status, reason)
        record_path = attempt_dir / "result.json"
        record_path.write_bytes(canonical_json_bytes(final))
        append_result(results_path, final)
        return final

    # Internal issue #99 tier 1: the inert-candidate gate. A cheap static tier that
    # may kill (never confirm): only a provably empty submission is refused
    # with the patch retained, before any
    # benchmark time is spent. Anything not provably inert proceeds normally.
    inert = classify_candidate_patch(patch_data)
    inert_entry = gate_entry(inert)
    if inert_entry is not None:
        result["gates"].append(inert_entry)
        return finish("REJECTED", inert_entry["detail"])

    try:
        verify_source(source, campaign["upstream"]["commit"], campaign["upstream"]["repository"])
        require_campaign_host(campaign)
        result["provenance"] = {
            "upstream_repository": campaign["upstream"]["repository"],
            "upstream_commit": campaign["upstream"]["commit"],
            "upstream_tree": git(
                source, "rev-parse", f"{campaign['upstream']['commit']}^{{tree}}"
            ).stdout.strip(),
            "measurement_state": "NOT_STARTED",
            "measurement_started_at": None,
            "measurement_completed_at": None,
            "benchmark_commands": [],
        }
        if result["provenance"]["upstream_tree"] != campaign["upstream"]["tree"]:
            raise InfrastructureError("source tree does not match campaign")
        git_tool = find_tool("git")
        python = Path(os.path.realpath(os.sys.executable))
        identity_env = clean_environment({})
        rustc, rustc_identity = selected_rustc_identity(
            campaign["upstream"]["toolchain"], identity_env
        )
        _selected_cargo, cargo_identity = selected_cargo_identity(
            campaign["upstream"]["toolchain"], identity_env
        )
        cargo_proxy = find_tool("cargo")
        cargo_proxy_version = subprocess.run(
            [str(cargo_proxy), "--version"], check=True, text=True, capture_output=True,
            timeout=30, env=identity_env,
        ).stdout
        git_version = subprocess.run(
            [str(git_tool), "--version"], check=True, text=True, capture_output=True,
            timeout=30, env=identity_env,
        ).stdout
        result["tools"] = {
            "cargo": cargo_identity,
            "cargo_proxy": executable_identity(cargo_proxy, cargo_proxy_version),
            "git": executable_identity(git_tool, git_version),
            "python": executable_identity(python, sys.version),
            "rustc": rustc_identity,
        }
        measurement = campaign["measurement"]
        timeout = measurement["timeout_seconds"]
        max_log = measurement["max_log_bytes"]

        workspace_path = (
            _calibration_workspace_path
            if _calibration_capability is _CALIBRATION_CAPABILITY
            else _candidate_workspace_path
        )
        with _candidate_execution_workspace(workspace_path) as root:
            candidate_cargo_home = root / "candidate-cargo-home"
            baseline_cargo_home = root / "baseline-cargo-home"
            prepare_isolated_cargo_home(candidate_cargo_home)
            prepare_isolated_cargo_home(baseline_cargo_home)
            common_env = clean_environment(
                {
                    **measurement["environment"],
                    "RUSTC": str(rustc),
                    "RUSTC_WRAPPER": "",
                    "RUSTC_WORKSPACE_WRAPPER": "",
                }
            )
            def side_env(target: Path, *, candidate_side: bool) -> dict[str, str]:
                # Invariant: evaluator-owned build outputs never land in the measured
                # source tree; cargo's target directory stays outside the worktree
                # whose bytes the content identity binds, so building cannot read as
                # candidate mutation.
                return {
                    **common_env,
                    "CARGO_HOME": str(
                        candidate_cargo_home if candidate_side else baseline_cargo_home
                    ),
                    "CARGO_TARGET_DIR": str(target),
                }

            candidate_env = side_env(root / "candidate-target", candidate_side=True)
            baseline_env = side_env(root / "baseline-target", candidate_side=False)

            baseline = root / "baseline"
            candidate = root / "candidate"
            oracle_campaign = "oracle" in campaign["commands"]
            for worktree in (baseline, candidate):
                git(source, "worktree", "add", "--detach", str(worktree), campaign["upstream"]["commit"])
            try:
                apply = subprocess.run(
                    [str(git_tool), "-C", str(candidate), "apply", "--index", str(retained_patch)],
                    text=True,
                    capture_output=True,
                    env=common_env,
                )
                if apply.returncode != 0:
                    result["gates"].append({"name": "patch-apply", "outcome": "failed", "detail": apply.stderr[-4000:]})
                    return finish("REJECTED", "PATCH_APPLY_FAILED")
                paths = changed_paths(candidate, campaign["upstream"]["commit"])
                result["changed_paths"] = paths
                accepted, rejected = classify_paths(paths, campaign)
                if not paths or rejected or accepted != sorted(paths):
                    result["gates"].append({"name": "edit-surface", "outcome": "failed", "rejected_paths": rejected})
                    return finish("REJECTED", "EDIT_SURFACE_VIOLATION")
                try:
                    validate_changed_files(candidate, paths, campaign["upstream"]["commit"])
                except InFileOracleEditError as exc:
                    result["gates"].append({"name": "edit-surface", "outcome": "failed", "detail": str(exc)})
                    return finish("REJECTED", "EDIT_SURFACE_VIOLATION")
                result["gates"].append({"name": "edit-surface", "outcome": "passed", "paths": paths})
                if oracle_campaign:
                    # Staged after the edit-surface verdict: evaluator file generation
                    # never precedes the candidate's declared-surface check.
                    stage_oracle_crate(
                        candidate, lab_root, campaign["upstream"]["toolchain"],
                        cargo_home=candidate_cargo_home,
                    )
                    stage_oracle_crate(
                        baseline, lab_root, campaign["upstream"]["toolchain"],
                        cargo_home=baseline_cargo_home,
                    )
                    result["provenance"]["oracle_lock_sha256"] = sha256_file(
                        candidate / ORACLE_CRATE_NAME / "Cargo.lock"
                    ) if (candidate / ORACLE_CRATE_NAME / "Cargo.lock").is_file() else None
                source_preparer = getattr(_candidate_command_executor, "prepare_source", None)
                if source_preparer is not None:
                    source_preparer(candidate)
                    source_preparer(baseline)
                # Invariant: a tree the identity cannot byte-bind is classified, never
                # measured: an unbindable candidate source is an edit-surface rejection
                # and an unbindable baseline is an evaluator-side infrastructure failure.
                try:
                    candidate_content_identity = worktree_content_identity(
                        candidate, campaign["upstream"]["commit"]
                    )
                except CampaignError as exc:
                    result["gates"].append(
                        {"name": "edit-surface", "outcome": "failed", "detail": str(exc)}
                    )
                    return finish("REJECTED", "EDIT_SURFACE_VIOLATION")
                try:
                    baseline_content_identity = worktree_content_identity(
                        baseline, campaign["upstream"]["commit"]
                    )
                except CampaignError as exc:
                    raise InfrastructureError(str(exc)) from exc
                try:
                    candidate_source_binding = tracked_source_content_identity(
                        candidate, campaign["upstream"]["commit"]
                    )
                    baseline_source_binding = tracked_source_content_identity(
                        baseline, campaign["upstream"]["commit"]
                    )
                except CampaignError as exc:
                    raise InfrastructureError(str(exc)) from exc

                def evaluation_sources_unchanged() -> bool:
                    # Invariant: candidate and baseline filesystem bytes equal their post-patch snapshots.
                    try:
                        return (
                            worktree_content_identity(
                                candidate, campaign["upstream"]["commit"]
                            ) == candidate_content_identity
                            and worktree_content_identity(
                                baseline, campaign["upstream"]["commit"]
                            ) == baseline_content_identity
                        )
                    except CampaignError:
                        return False

                def run_retained_command(
                    argv: Sequence[str],
                    *,
                    cwd: Path,
                    env: dict[str, str],
                    timeout_seconds: int,
                    max_log_bytes: int,
                    log_path: Path,
                    artifact_kind: str,
                ) -> CommandResult:
                    try:
                        return run_command(
                            argv,
                            cwd=cwd,
                            env=env,
                            timeout_seconds=timeout_seconds,
                            max_log_bytes=max_log_bytes,
                            log_path=log_path,
                        )
                    finally:
                        if log_path.is_file():
                            result["artifacts"].append(
                                {
                                    "kind": artifact_kind,
                                    "path": str(log_path.relative_to(artifacts_root)),
                                    "sha256": sha256_file(log_path),
                                }
                            )

                # Trust-boundary invariant: candidate and baseline bytes must still
                # match their post-patch snapshots before preserving any command
                # success or runner failure.
                def run_candidate_command(
                    argv: Sequence[str],
                    *,
                    cwd: Path,
                    env: dict[str, str],
                    timeout_seconds: int,
                    max_log_bytes: int,
                    log_path: Path,
                    artifact_kind: str,
                ) -> CommandResult:
                    try:
                        executor = _candidate_command_executor or run_command
                        try:
                            command_result = executor(
                                argv,
                                cwd=cwd,
                                env=env,
                                timeout_seconds=timeout_seconds,
                                max_log_bytes=max_log_bytes,
                                log_path=log_path,
                            )
                        finally:
                            if log_path.is_file():
                                result["artifacts"].append(
                                    {
                                        "kind": artifact_kind,
                                        "path": str(log_path.relative_to(artifacts_root)),
                                        "sha256": sha256_file(log_path),
                                    }
                                )
                    except (InfrastructureError, OSError, subprocess.SubprocessError):
                        # Candidate source integrity outranks command-runner failures.
                        # Otherwise a candidate can mutate an evaluation tree and mask
                        # that rejection behind a descendant-held stream or similar
                        # teardown failure.
                        if not evaluation_sources_unchanged():
                            raise EvaluationSourceMutationError(
                                "candidate command mutated an evaluation source"
                            ) from None
                        raise
                    if not evaluation_sources_unchanged():
                        raise EvaluationSourceMutationError(
                            "candidate command mutated an evaluation source"
                        )
                    return command_result

                command_index = 0
                for group in (ORACLE_CHECK_GROUPS if oracle_campaign else CHECK_GROUPS):
                    for command in campaign["commands"][group]:
                        argv = expand_command(
                            command,
                            worktree=candidate if group != "oracle" else candidate / ORACLE_CRATE_NAME,
                            target_dir=root / "candidate-target",
                            lab_root=lab_root,
                        )
                        log = attempt_dir / f"{command_index:02d}-{group}.log"
                        command_index += 1
                        command_result = run_candidate_command(
                            argv,
                            cwd=candidate if group != "oracle" else candidate / ORACLE_CRATE_NAME,
                            env=candidate_env,
                            timeout_seconds=timeout, max_log_bytes=max_log, log_path=log,
                            artifact_kind="log",
                        )
                        # Invariant: source integrity outranks the command outcome, so a failing
                        # or resource-limited candidate cannot mask tampering behind its failure.
                        if not evaluation_sources_unchanged():
                            result["gates"].append(
                                {"name": group, "outcome": "failed", "detail": "evaluation source mutated"}
                            )
                            return finish("REJECTED", "EVALUATION_SOURCE_MUTATED")
                        if command_result.timed_out or command_result.output_exceeded:
                            result["gates"].append({"name": group, "outcome": "infrastructure_failed", "command": command_result.argv})
                            return finish("INFRASTRUCTURE_FAILED", "CHECK_RESOURCE_LIMIT")
                        if command_result.returncode != 0:
                            if command_result.returncode < 0:
                                result["gates"].append(
                                    {"name": group, "outcome": "infrastructure_failed", "command": command_result.argv}
                                )
                                return finish("INFRASTRUCTURE_FAILED", "CHECK_TOOL_FAILURE")
                            baseline_argv = expand_command(
                                command,
                                worktree=baseline / ORACLE_CRATE_NAME if group == "oracle" else baseline,
                                target_dir=root / "baseline-target",
                                lab_root=lab_root,
                            )
                            diagnostic_log = attempt_dir / f"{command_index - 1:02d}-{group}-baseline-diagnostic.log"
                            diagnostic = run_retained_command(
                                baseline_argv,
                                cwd=baseline if group != "oracle" else baseline / ORACLE_CRATE_NAME,
                                env=baseline_env,
                                timeout_seconds=timeout,
                                max_log_bytes=max_log,
                                log_path=diagnostic_log,
                                artifact_kind="diagnostic-log",
                            )
                            if diagnostic.timed_out or diagnostic.output_exceeded or diagnostic.returncode != 0:
                                result["gates"].append(
                                    {
                                        "name": group,
                                        "outcome": "infrastructure_failed",
                                        "candidate_command": command_result.argv,
                                        "baseline_command": diagnostic.argv,
                                    }
                                )
                                return finish("INFRASTRUCTURE_FAILED", "CHECK_INFRASTRUCTURE_FAILURE")
                            result["gates"].append({"name": group, "outcome": "failed", "command": command_result.argv})
                            return finish("REJECTED", f"{group.upper()}_FAILED")
                        result["gates"].append({"name": group, "outcome": "passed", "command": command_result.argv})

                if oracle_campaign:
                    # Parent-owned oracle protocol (internal issue #78): the candidate's
                    # bench exit code above is defense in depth, not the verdict.
                    # The verdict is decided here: the parent generates fresh
                    # salted inputs, drives the identically staged baseline
                    # worker as the reference, and compares output bytes itself.
                    protocol = campaign["oracle_protocol"]
                    protocol_salt = int.from_bytes(os.urandom(8), "big") % (2**31 - 1)
                    # Both kernels are verified on fresh salted input at every
                    # declared size (internal issue #191): a candidate that is honest on
                    # the bench's deterministic vectors and wrong elsewhere
                    # must fail here, for the forward transform as well.
                    verify_plan = [
                        (log_size, op)
                        for log_size in protocol["verify_logs"]
                        for op in (OP_IFFT, OP_FFT)
                    ]
                    requests = [
                        OracleRequest(
                            request_id=index,
                            op=op,
                            input_bytes=generate_protocol_input(
                                protocol, log_size, protocol_salt
                            ),
                        )
                        for index, (log_size, op) in enumerate(verify_plan)
                    ]
                    evidence: dict[str, Any] = {
                        "kind": "oracle-protocol",
                        "salt": protocol_salt,
                        "verify_logs": protocol["verify_logs"],
                        **(
                            {"input_generation": protocol["input_generation"]}
                            if "input_generation" in protocol
                            else {}
                        ),
                        **(
                            {
                                "cpu_quota_headroom_slots": protocol[
                                    "cpu_quota_headroom_slots"
                                ]
                            }
                            if "cpu_quota_headroom_slots" in protocol
                            else {}
                        ),
                        "requests": [
                            {
                                "request_id": request.request_id,
                                "log_size": log_size,
                                "operation": op,
                                "input_len": len(request.input_bytes),
                                "input_sha256": hashlib.sha256(request.input_bytes).hexdigest(),
                            }
                            for request, (log_size, op) in zip(requests, verify_plan)
                        ],
                    }
                    # Raw samples are retained alongside the digests: hashes
                    # bind the bytes the parent compared, but only the bytes
                    # let a third party verify the hashes. Bounded so a
                    # pathological campaign cannot fill the disk with
                    # evidence; digests are always retained either way.
                    raw_samples: dict[str, list[bytes]] = {
                        "inputs": [request.input_bytes for request in requests],
                        "reference_outputs": [],
                        "candidate_outputs": [],
                    }

                    def record_protocol_evidence() -> None:
                        flattened = [
                            (group, chunk)
                            for group, chunks in raw_samples.items()
                            for chunk in chunks
                        ]
                        total_raw = sum(len(chunk) for _, chunk in flattened)
                        budget = ORACLE_MAX_RAW_SAMPLE_BYTES
                        if total_raw > budget:
                            # Graceful truncation: always retain at least one
                            # durable sample and record exactly what was kept
                            # and dropped, so an over-cap attempt never loses
                            # raw evidence entirely.
                            retained: list[tuple[str, bytes]] = []
                            kept = 0
                            for entry in flattened:
                                if retained and kept + len(entry[1]) > ORACLE_MIN_RETAINED_SAMPLE_BYTES:
                                    break
                                if kept + len(entry[1]) > budget:
                                    break
                                retained.append(entry)
                                kept += len(entry[1])
                            evidence["raw_samples_truncated"] = True
                            evidence["raw_samples_omitted"] = total_raw - kept
                            flattened = retained
                        samples_path = attempt_dir / "oracle-protocol-samples.bin"
                        index: list[dict[str, Any]] = []
                        offset = 0
                        with samples_path.open("wb") as handle:
                            for group, chunk in flattened:
                                handle.write(chunk)
                                index.append(
                                    {
                                        "group": group,
                                        "offset": offset,
                                        "length": len(chunk),
                                        "sha256": hashlib.sha256(chunk).hexdigest(),
                                    }
                                )
                                offset += len(chunk)
                        # Independent read-back: every indexed slice must
                        # re-hash to its recorded digest before the evidence
                        # is claimed retained. A writer/verifier skew fails
                        # closed instead of shipping unverifiable evidence.
                        # Verification streams bounded chunks from disk so the
                        # read-back never doubles the artifact's memory.
                        blob_size = samples_path.stat().st_size
                        expected_offset = 0
                        with samples_path.open("rb") as handle:
                            for entry in index:
                                if entry["offset"] != expected_offset or entry["offset"] + entry["length"] > blob_size:
                                    raise InfrastructureError(
                                        "oracle protocol sample self-verification failed"
                                    )
                                handle.seek(entry["offset"])
                                digest = hashlib.sha256()
                                remaining = entry["length"]
                                while remaining > 0:
                                    chunk = handle.read(min(1 << 20, remaining))
                                    if not chunk:
                                        raise InfrastructureError(
                                            "oracle protocol sample self-verification failed"
                                        )
                                    digest.update(chunk)
                                    remaining -= len(chunk)
                                if digest.hexdigest() != entry["sha256"]:
                                    raise InfrastructureError(
                                        "oracle protocol sample self-verification failed"
                                    )
                                expected_offset = entry["offset"] + entry["length"]
                            if expected_offset != blob_size:
                                raise InfrastructureError(
                                    "oracle protocol sample self-verification failed"
                                )
                        evidence["raw_samples_retained"] = True
                        evidence["raw_samples"] = index
                        evidence["raw_samples_bytes"] = offset
                        result["artifacts"].append(
                            {
                                "kind": "oracle-protocol-samples",
                                "path": str(samples_path.relative_to(artifacts_root)),
                                "sha256": sha256_file(samples_path),
                            }
                        )
                        evidence_path = attempt_dir / "oracle-protocol.json"
                        evidence_path.write_text(
                            json.dumps(evidence, indent=2, sort_keys=True), encoding="utf-8"
                        )
                        result["artifacts"].append(
                            {
                                "kind": "oracle-protocol-evidence",
                                "path": str(evidence_path.relative_to(artifacts_root)),
                                "sha256": sha256_file(evidence_path),
                            }
                        )

                    reference_worker = root / "baseline-target" / "release" / "oracle-worker"
                    if not reference_worker.is_file():
                        # The oracle group runs on the candidate side; the
                        # reference worker is parent-owned, so the parent runs
                        # the campaign's designated worker-build command against
                        # the identically staged baseline crate itself.
                        build_command = campaign["commands"]["oracle"][protocol["build_command_index"]]
                        baseline_argv = expand_command(
                            build_command,
                            worktree=baseline / ORACLE_CRATE_NAME,
                            target_dir=root / "baseline-target",
                            lab_root=lab_root,
                        )
                        build_log = attempt_dir / "oracle-protocol-baseline-build.log"
                        built = run_retained_command(
                            baseline_argv,
                            cwd=baseline / ORACLE_CRATE_NAME,
                            env=baseline_env,
                            timeout_seconds=timeout,
                            max_log_bytes=max_log,
                            log_path=build_log,
                            artifact_kind="log",
                        )
                        if built.timed_out or built.output_exceeded or built.returncode != 0:
                            record_protocol_evidence()
                            result["gates"].append(
                                {
                                    "name": "oracle-protocol",
                                    "outcome": "infrastructure_failed",
                                    "detail": f"reference worker build failed: {baseline_argv}",
                                }
                            )
                            return finish("INFRASTRUCTURE_FAILED", "ORACLE_REFERENCE_WORKER_FAILURE")
                    # Imported lazily: the containment adapters pull in the
                    # supervisor, which itself imports this module.
                    from .oracle_containment import (
                        ContainmentError,
                        build_requested_containment,
                    )

                    try:
                        containment_options: dict[str, Any] = {
                            "cpu_affinity": campaign["measurement"].get(
                                "cpu_affinity", []
                            )
                        }
                        if "worker_memory_bytes" in protocol:
                            containment_options["memory_bytes"] = protocol[
                                "worker_memory_bytes"
                            ]
                        if "cpu_quota_headroom_slots" in protocol:
                            containment_options["quota_headroom_slots"] = protocol[
                                "cpu_quota_headroom_slots"
                            ]
                        containment_mode, containment_factory = (
                            build_requested_containment(
                                protocol["wall_seconds"],
                                **containment_options,
                            )
                        )
                        required_containment = campaign.get("activation", {}).get(
                            "containment_profile"
                        )
                        if (
                            required_containment is not None
                            and containment_mode != required_containment
                        ):
                            raise ContainmentError(
                                "activated campaign requires "
                                f"{required_containment} containment"
                            )
                        reference_containment = containment_factory()
                        candidate_containment = containment_factory()
                    except ContainmentError as exc:
                        result["gates"].append(
                            {
                                "name": "oracle-protocol",
                                "outcome": "infrastructure_failed",
                                "detail": f"containment unavailable: {exc}",
                            }
                        )
                        return finish(
                            "INFRASTRUCTURE_FAILED", "ORACLE_CONTAINMENT_UNAVAILABLE"
                        )
                    evidence["containment"] = {"requested": containment_mode}
                    reference = run_oracle_worker(
                        reference_worker,
                        requests,
                        wall_seconds=protocol["wall_seconds"],
                        containment=reference_containment,
                    )
                    evidence["containment"]["reference"] = reference.containment
                    evidence["reference"] = {
                        "status": reference.status,
                        "reason": reference.reason,
                        "wall_seconds": reference.wall_seconds,
                        "worker_sha256": reference.worker_sha256,
                        "output_sha256": [
                            hashlib.sha256(response.output_bytes).hexdigest()
                            for response in reference.responses
                        ],
                    }
                    raw_samples["reference_outputs"] = [
                        response.output_bytes for response in reference.responses
                    ]
                    if reference.status != "COMPLETED":
                        record_protocol_evidence()
                        result["gates"].append(
                            {
                                "name": "oracle-protocol",
                                "outcome": "infrastructure_failed",
                                "detail": f"reference worker {reference.status}: {reference.reason}",
                            }
                        )
                        return finish("INFRASTRUCTURE_FAILED", "ORACLE_REFERENCE_WORKER_FAILURE")
                    measured = run_oracle_worker(
                        root / "candidate-target" / "release" / "oracle-worker",
                        requests,
                        wall_seconds=protocol["wall_seconds"],
                        containment=candidate_containment,
                    )
                    evidence["containment"]["candidate"] = measured.containment
                    evidence["candidate"] = {
                        "status": measured.status,
                        "reason": measured.reason,
                        "wall_seconds": measured.wall_seconds,
                        "worker_sha256": measured.worker_sha256,
                        "output_sha256": [
                            hashlib.sha256(response.output_bytes).hexdigest()
                            for response in measured.responses
                        ],
                    }
                    raw_samples["candidate_outputs"] = [
                        response.output_bytes for response in measured.responses
                    ]
                    if measured.status == "INFRASTRUCTURE_FAILED":
                        record_protocol_evidence()
                        measured_containment = measured.containment or {}
                        limit_hit = measured_containment.get("limit_failure") is not None
                        result["gates"].append(
                            {
                                "name": "oracle-protocol",
                                "outcome": "infrastructure_failed",
                                "detail": f"candidate worker: {measured.reason}",
                            }
                        )
                        if limit_hit:
                            return finish("INFRASTRUCTURE_FAILED", "ORACLE_RESOURCE_LIMIT")
                        return finish("INFRASTRUCTURE_FAILED", "ORACLE_WORKER_INFRASTRUCTURE")
                    if measured.status != "COMPLETED":
                        # The candidate-controlled binary violated the
                        # evaluator's framing; a genuine kernel cannot fail
                        # this way, so this is rejection, not infrastructure.
                        record_protocol_evidence()
                        result["gates"].append(
                            {
                                "name": "oracle-protocol",
                                "outcome": "failed",
                                "detail": f"candidate worker {measured.status}: {measured.reason}",
                            }
                        )
                        return finish("REJECTED", "ORACLE_WORKER_PROTOCOL")
                    for request, (log_size, op), expected, actual in zip(
                        requests, verify_plan, reference.responses, measured.responses
                    ):
                        if expected.status != 0:
                            record_protocol_evidence()
                            result["gates"].append(
                                {
                                    "name": "oracle-protocol",
                                    "outcome": "infrastructure_failed",
                                    "detail": (
                                        f"reference worker reported status {expected.status} "
                                        f"for log {log_size} op {op}"
                                    ),
                                }
                            )
                            return finish("INFRASTRUCTURE_FAILED", "ORACLE_REFERENCE_WORKER_FAILURE")
                        if actual.status != 0:
                            record_protocol_evidence()
                            result["gates"].append(
                                {
                                    "name": "oracle-protocol",
                                    "outcome": "failed",
                                    "detail": (
                                        f"candidate worker reported status {actual.status} "
                                        f"for log {log_size} op {op}"
                                    ),
                                }
                            )
                            return finish("REJECTED", "ORACLE_WORKER_ERROR")
                        if actual.output_bytes != expected.output_bytes:
                            common = min(len(expected.output_bytes), len(actual.output_bytes))
                            first_difference = common
                            for index in range(common):
                                if expected.output_bytes[index] != actual.output_bytes[index]:
                                    first_difference = index
                                    break
                            record_protocol_evidence()
                            result["gates"].append(
                                {
                                    "name": "oracle-protocol",
                                    "outcome": "failed",
                                    "detail": (
                                        f"kernel oracle mismatch: log={log_size} op={op} "
                                        f"request={request.request_id} "
                                        f"first_difference={first_difference} "
                                        f"reference_len={len(expected.output_bytes)} "
                                        f"candidate_len={len(actual.output_bytes)}"
                                    ),
                                }
                            )
                            return finish("REJECTED", "ORACLE_MISMATCH")
                    record_protocol_evidence()
                    result["gates"].append(
                        {"name": "oracle-protocol", "outcome": "passed", "requests": len(requests)}
                    )

                # Non-oracle campaigns rebuild from clean evaluator-owned target
                # directories before measurement. Oracle campaigns measure the
                # exact staged worker binaries built and checked above, so those
                # binaries must remain available for the parent-owned protocol.
                if not oracle_campaign:
                    reset_target_directory(root / "baseline-target")
                    reset_target_directory(root / "candidate-target")
                if not evaluation_sources_unchanged():
                    result["gates"].append(
                        {"name": "measurement-preflight", "outcome": "failed", "detail": "evaluation source mutated"}
                    )
                    return finish("REJECTED", "EVALUATION_SOURCE_MUTATED")
                free_bytes = shutil.disk_usage(root).free
                if free_bytes < campaign["measurement"]["min_free_disk_bytes"]:
                    # Invariant: measurement never starts without the policy's disk headroom,
                    # so a filled disk cannot corrupt a paired run.
                    result["gates"].append(
                        {
                            "name": "measurement-preflight",
                            "outcome": "infrastructure_failed",
                            "detail": f"free disk bytes {free_bytes} below policy floor",
                        }
                    )
                    return finish("INFRASTRUCTURE_FAILED", "INSUFFICIENT_DISK")

                benchmark = campaign["commands"]["benchmark"]
                baseline_samples: list[float] = []
                candidate_samples: list[float] = []
                baseline_operation_samples: dict[str, list[float]] = {
                    "ifft": [],
                    "fft": [],
                }
                candidate_operation_samples: dict[str, list[float]] = {
                    "ifft": [],
                    "fft": [],
                }
                metric_name: str | None = None
                oracle_measurement_evidence: dict[str, Any] | None = None
                paired_oracle_protocol = False
                phased_oracle_protocol = False
                stable_oracle_protocol = False
                deferred_completion_protocol = False

                if oracle_campaign:
                    protocol = campaign["oracle_protocol"]
                    paired_oracle_protocol = "operations" in protocol
                    phased_oracle_protocol = protocol.get(
                        "timing_mode"
                    ) in PHASED_ORACLE_TIMING_MODES
                    stable_oracle_protocol = (
                        protocol.get("timing_mode") in STABLE_ORACLE_TIMING_MODES
                    )
                    deferred_completion_protocol = (
                        protocol.get("timing_mode")
                        in DEFERRED_ORACLE_TIMING_MODES
                    )
                    service_qualified_protocol = (
                        protocol.get("timing_mode") == STABLE_ORACLE_TIMING_V4
                    )
                    if containment_mode == "cgroup-supervised":
                        timing_boundary = (
                            "AFTER_PINNED_IN_PROCESS_WARMUP_AND_MEASURED_PRELOAD_RESPONSES_"
                            "THROUGH_COMPACT_RUN_COMPLETION_EXCLUDING_OUTPUT_ENCODING_AND_FETCH"
                            if deferred_completion_protocol
                            else
                            "AFTER_PINNED_IN_PROCESS_WARMUP_AND_MEASURED_PRELOAD_RESPONSES_"
                            "THROUGH_COMMITTED_RUN_RESPONSE_EXCLUDING_RESULT_FETCH"
                            if stable_oracle_protocol
                            else "AFTER_PRELOAD_RESPONSES_THROUGH_COMMITTED_RUN_RESPONSE_EXCLUDING_RESULT_FETCH"
                            if phased_oracle_protocol
                            else "AFTER_PREPARATION_RESPONSE_THROUGH_WORKER_MAIN_EXIT_INCLUDING_IPC"
                            if paired_oracle_protocol
                            else "EVALUATOR_START_THROUGH_WORKER_MAIN_EXIT_INCLUDING_IPC"
                        )
                    else:
                        timing_boundary = (
                            "AFTER_PINNED_IN_PROCESS_WARMUP_AND_MEASURED_PRELOAD_RESPONSES_"
                            "THROUGH_COMPACT_RUN_COMPLETION_EXCLUDING_OUTPUT_ENCODING_AND_FETCH"
                            if deferred_completion_protocol
                            else
                            "AFTER_PINNED_IN_PROCESS_WARMUP_AND_MEASURED_PRELOAD_RESPONSES_"
                            "THROUGH_COMMITTED_RUN_RESPONSE_EXCLUDING_RESULT_FETCH"
                            if stable_oracle_protocol
                            else "AFTER_PRELOAD_RESPONSES_THROUGH_COMMITTED_RUN_RESPONSE_EXCLUDING_RESULT_FETCH"
                            if phased_oracle_protocol
                            else "AFTER_PREPARATION_RESPONSE_THROUGH_POST_TEARDOWN_OBSERVATION_INCLUDING_IPC"
                            if paired_oracle_protocol
                            else "EVALUATOR_START_THROUGH_POST_TEARDOWN_OBSERVATION_INCLUDING_IPC"
                        )
                    oracle_measurement_evidence = {
                        "kind": "oracle-worker-measurement",
                        "protocol_version": (
                            8
                            if service_qualified_protocol
                            else 7
                            if deferred_completion_protocol
                            else 6
                            if stable_oracle_protocol
                            else 5
                            if phased_oracle_protocol
                            else 3
                            if paired_oracle_protocol
                            else 2
                        ),
                        "measurement_log": protocol["measurement_log"],
                        "requests_per_sample": protocol["requests_per_sample"],
                        "containment_requested": containment_mode,
                        "timing_boundary": timing_boundary,
                        **(
                            {
                                "operations": protocol["operations"],
                                "worker_bindings": {},
                                **(
                                    {"timing_mode": protocol["timing_mode"]}
                                    if phased_oracle_protocol
                                    else {}
                                ),
                                **(
                                    {"input_generation": protocol["input_generation"]}
                                    if "input_generation" in protocol
                                    else {}
                                ),
                                **(
                                    {
                                        "cpu_quota_headroom_slots": protocol[
                                            "cpu_quota_headroom_slots"
                                        ]
                                    }
                                    if "cpu_quota_headroom_slots" in protocol
                                    else {}
                                ),
                                **(
                                    {
                                        "warmup_requests_per_sample": protocol[
                                            "warmup_requests_per_sample"
                                        ],
                                        "thread_pinning": protocol[
                                            "thread_pinning"
                                        ],
                                    }
                                    if stable_oracle_protocol
                                    else {}
                                ),
                                **(
                                    {
                                        "worker_memory_bytes": protocol[
                                            "worker_memory_bytes"
                                        ],
                                        "baseline_minimum_timed_seconds": protocol[
                                            "baseline_minimum_timed_seconds"
                                        ],
                                    }
                                    if service_qualified_protocol
                                    else {}
                                ),
                            }
                            if paired_oracle_protocol
                            else {}
                        ),
                        "events": [],
                    }

                def retain_oracle_measurement_evidence() -> None:
                    if oracle_measurement_evidence is None:
                        return
                    evidence_path = attempt_dir / "oracle-worker-measurement.json"
                    evidence_path.write_text(
                        json.dumps(oracle_measurement_evidence, indent=2, sort_keys=True),
                        encoding="utf-8",
                    )
                    result["artifacts"].append(
                        {
                            "kind": "oracle-worker-measurement-evidence",
                            "path": str(evidence_path.relative_to(artifacts_root)),
                            "sha256": sha256_file(evidence_path),
                        }
                    )

                def oracle_requests(
                    event_index: int,
                ) -> dict[
                    str,
                    tuple[
                        list[OracleRequest],
                        dict[str, Any],
                        int,
                        int | None,
                        dict[str, Any] | None,
                    ],
                ]:
                    if oracle_measurement_evidence is None:
                        raise InfrastructureError("oracle measurement contract is unavailable")
                    protocol = campaign["oracle_protocol"]
                    salt = int.from_bytes(os.urandom(16), "big")
                    streams: dict[
                        str,
                        tuple[
                            list[OracleRequest],
                            dict[str, Any],
                            int,
                            int | None,
                            dict[str, Any] | None,
                        ],
                    ] = {}
                    operations = (
                        protocol["operations"]
                        if paired_oracle_protocol
                        else ["ifft"]
                    )
                    operation_codes = {
                        "ifft": (OP_PREPARE_IFFT, OP_PREPARED_IFFT),
                        "fft": (OP_PREPARE_FFT, OP_PREPARED_FFT),
                    }
                    phased_codes = {
                        "ifft": (
                            OP_PREPARE_IFFT,
                            OP_PRELOAD_IFFT,
                            OP_RUN_PRELOADED_IFFT,
                            OP_FETCH_PRELOADED_IFFT,
                        ),
                        "fft": (
                            OP_PREPARE_FFT,
                            OP_PRELOAD_FFT,
                            OP_RUN_PRELOADED_FFT,
                            OP_FETCH_PRELOADED_FFT,
                        ),
                    }
                    deferred_run_codes = {
                        "ifft": OP_RUN_DEFERRED_IFFT,
                        "fft": OP_RUN_DEFERRED_FFT,
                    }
                    for operation_index, operation in enumerate(operations):
                        phase_layout: dict[str, Any] | None = None
                        warmup_request_set: dict[str, Any] | None = None
                        if paired_oracle_protocol:
                            prepare_op, measured_op = operation_codes[operation]
                            if phased_oracle_protocol:
                                (
                                    prepare_op,
                                    measured_op,
                                    run_op,
                                    fetch_op,
                                ) = phased_codes[operation]
                            request_base = (event_index << 10) | (operation_index << 8)
                            measured_offset = 0
                            if stable_oracle_protocol:
                                warmup_count = protocol[
                                    "warmup_requests_per_sample"
                                ]
                                warmup_salt = int.from_bytes(os.urandom(16), "big")
                                while warmup_salt == salt:
                                    warmup_salt = int.from_bytes(
                                        os.urandom(16), "big"
                                    )
                                configure = OracleRequest(
                                    request_id=request_base,
                                    op=OP_CONFIGURE_PINNED_RUNTIME,
                                    input_bytes=encode_pinned_runtime_request(
                                        campaign["measurement"]["cpu_affinity"]
                                    ),
                                )
                                warmup_preparation = OracleRequest(
                                    request_id=request_base | 1,
                                    op=prepare_op,
                                    input_bytes=struct.pack(
                                        "<I", protocol["measurement_log"]
                                    ),
                                )
                                warmup_requests: list[OracleRequest] = []
                                for request_index in range(warmup_count):
                                    input_bytes = generate_protocol_input(
                                        protocol,
                                        protocol["measurement_log"],
                                        warmup_salt
                                        + operation_index * warmup_count
                                        + request_index,
                                    )
                                    if operation == "fft":
                                        input_bytes = transpose_simd_lanes(
                                            input_bytes,
                                            protocol["measurement_log"],
                                        )
                                    warmup_requests.append(
                                        OracleRequest(
                                            request_id=request_base
                                            | (2 + request_index),
                                            op=measured_op,
                                            input_bytes=input_bytes,
                                        )
                                    )
                                warmup_run = OracleRequest(
                                    request_id=request_base | (2 + warmup_count),
                                    op=run_op,
                                    input_bytes=struct.pack("<I", warmup_count),
                                )
                                measured_offset = 3 + warmup_count
                                warmup_request_set = {
                                    "salt": str(warmup_salt),
                                    "input_layout": (
                                        "simd-lane-transposed"
                                        if operation == "fft"
                                        else "natural"
                                    ),
                                    "requests": [
                                        {
                                            "request_id": request.request_id,
                                            "operation": request.op,
                                            "input_bytes": len(request.input_bytes),
                                            "input_sha256": hashlib.sha256(
                                                request.input_bytes
                                            ).hexdigest(),
                                        }
                                        for request in warmup_requests
                                    ],
                                }
                            preparation = OracleRequest(
                                request_id=request_base | measured_offset,
                                op=prepare_op,
                                input_bytes=struct.pack(
                                    "<I", protocol["measurement_log"]
                                ),
                            )
                            measured_requests = []
                            for request_index in range(
                                protocol["requests_per_sample"]
                            ):
                                input_bytes = generate_protocol_input(
                                    protocol,
                                    protocol["measurement_log"],
                                    salt
                                    + operation_index
                                    * protocol["requests_per_sample"]
                                    + request_index,
                                )
                                if operation == "fft":
                                    input_bytes = transpose_simd_lanes(
                                        input_bytes, protocol["measurement_log"]
                                    )
                                measured_requests.append(
                                    OracleRequest(
                                        request_id=request_base
                                        | (measured_offset + request_index + 1),
                                        op=measured_op,
                                        input_bytes=input_bytes,
                                    )
                                )
                            if phased_oracle_protocol:
                                measured_run_offset = (
                                    measured_offset
                                    + protocol["requests_per_sample"]
                                    + 1
                                )
                                run_request = OracleRequest(
                                    request_id=request_base | measured_run_offset,
                                    op=(
                                        deferred_run_codes[operation]
                                        if deferred_completion_protocol
                                        else run_op
                                    ),
                                    input_bytes=struct.pack(
                                        "<I", protocol["requests_per_sample"]
                                    ),
                                )
                                fetch_requests = [
                                    OracleRequest(
                                        request_id=request_base
                                        | (
                                            measured_run_offset
                                            + 1
                                            + request_index
                                        ),
                                        op=fetch_op,
                                        input_bytes=struct.pack("<I", request_index),
                                    )
                                    for request_index in range(
                                        protocol["requests_per_sample"]
                                    )
                                ]
                                if stable_oracle_protocol:
                                    requests = [
                                        configure,
                                        warmup_preparation,
                                        *warmup_requests,
                                        warmup_run,
                                        preparation,
                                        *measured_requests,
                                        run_request,
                                        *fetch_requests,
                                    ]
                                    phase_layout = {
                                        "configure": 0,
                                        "warmup_prepare": 1,
                                        "warmup_preload": [
                                            2,
                                            2 + warmup_count,
                                        ],
                                        "warmup_run": 2 + warmup_count,
                                        "prepare": 3 + warmup_count,
                                        "preload": [
                                            4 + warmup_count,
                                            4
                                            + warmup_count
                                            + len(measured_requests),
                                        ],
                                        "run": len(requests)
                                        - len(fetch_requests)
                                        - 1,
                                        "fetch": [
                                            len(requests) - len(fetch_requests),
                                            len(requests),
                                        ],
                                    }
                                    prefix_count = phase_layout["run"]
                                else:
                                    requests = [
                                        preparation,
                                        *measured_requests,
                                        run_request,
                                        *fetch_requests,
                                    ]
                                    prefix_count = 1 + len(measured_requests)
                                timed_count = 1
                            else:
                                requests = [preparation, *measured_requests]
                                prefix_count = 1
                                timed_count = None
                        else:
                            measured_requests = [
                                OracleRequest(
                                    request_id=(event_index << 8) | request_index,
                                    op=OP_IFFT,
                                    input_bytes=generate_protocol_input(
                                        protocol,
                                        protocol["measurement_log"],
                                        salt + request_index,
                                    ),
                                )
                                for request_index in range(
                                    protocol["requests_per_sample"]
                                )
                            ]
                            requests = measured_requests
                            prefix_count = 0
                            timed_count = None
                        streams[operation] = (
                            requests,
                            {
                                "salt": str(salt),
                                **(
                                    {
                                        "input_layout": (
                                            "simd-lane-transposed"
                                            if operation == "fft"
                                            else "natural"
                                        )
                                    }
                                    if paired_oracle_protocol
                                    else {}
                                ),
                                "requests": [
                                    {
                                        "request_id": request.request_id,
                                        "operation": request.op,
                                        "input_bytes": len(request.input_bytes),
                                        "input_sha256": hashlib.sha256(
                                            request.input_bytes
                                        ).hexdigest(),
                                    }
                                    for request in measured_requests
                                ],
                                **(
                                    {"warmup": warmup_request_set}
                                    if warmup_request_set is not None
                                    else {}
                                ),
                            },
                            prefix_count,
                            timed_count,
                            phase_layout,
                        )
                    return streams

                def measure_oracle_worker(
                    label: str,
                    target: Path,
                    index: int,
                    request_streams: dict[
                        str,
                        tuple[
                            list[OracleRequest],
                            dict[str, Any],
                            int,
                            int | None,
                            dict[str, Any] | None,
                        ],
                    ],
                    phase: str,
                ) -> tuple[float, dict[str, list[bytes]], dict[str, float]]:
                    nonlocal metric_name
                    worker_path = target / "release" / "oracle-worker"
                    timed_worker = target.name.removesuffix("-target")
                    result["provenance"]["benchmark_commands"].append(
                        [
                            "oracle-worker-protocol-v1",
                            f"side={label}",
                            f"worker={timed_worker}",
                            f"phase={phase}",
                            f"log={campaign['oracle_protocol']['measurement_log']}",
                            f"requests={campaign['oracle_protocol']['requests_per_sample']}",
                            *(
                                ["operations=ifft,fft", "setup=untimed-prefix"]
                                if paired_oracle_protocol
                                else []
                            ),
                        ]
                    )
                    outputs: dict[str, list[bytes]] = {}
                    operation_values: dict[str, float] = {}
                    for operation, (
                        requests,
                        request_evidence,
                        prefix_count,
                        timed_count,
                        phase_layout,
                    ) in request_streams.items():
                        try:
                            measurement_containment = containment_factory()
                        except ContainmentError as exc:
                            raise OracleMeasurementFailure(
                                "INFRASTRUCTURE_FAILED",
                                "ORACLE_CONTAINMENT_UNAVAILABLE",
                                f"{label} measurement containment unavailable: {exc}",
                            ) from exc
                        measured = run_oracle_worker(
                            worker_path,
                            requests,
                            wall_seconds=campaign["oracle_protocol"]["wall_seconds"],
                            containment=measurement_containment,
                            untimed_prefix_requests=prefix_count,
                            timed_response_requests=timed_count,
                            record_service_window=service_qualified_protocol,
                        )
                        runtime_responses: list[OracleResponse] = []
                        warmup_preparation_responses: list[OracleResponse] = []
                        warmup_preload_responses: list[OracleResponse] = []
                        warmup_run_responses: list[OracleResponse] = []
                        if stable_oracle_protocol:
                            if phase_layout is None:
                                raise OracleMeasurementFailure(
                                    "INFRASTRUCTURE_FAILED",
                                    "ORACLE_REFERENCE_WORKER_FAILURE",
                                    "stable oracle request layout is unavailable",
                                )

                            def phase_response(index: int) -> list[OracleResponse]:
                                return measured.responses[index : index + 1]

                            def phase_responses(bounds: list[int]) -> list[OracleResponse]:
                                return measured.responses[bounds[0] : bounds[1]]

                            runtime_responses = phase_response(
                                phase_layout["configure"]
                            )
                            warmup_preparation_responses = phase_response(
                                phase_layout["warmup_prepare"]
                            )
                            warmup_preload_responses = phase_responses(
                                phase_layout["warmup_preload"]
                            )
                            warmup_run_responses = phase_response(
                                phase_layout["warmup_run"]
                            )
                            preparation_responses = phase_response(
                                phase_layout["prepare"]
                            )
                            preload_responses = phase_responses(
                                phase_layout["preload"]
                            )
                            run_responses = phase_response(phase_layout["run"])
                            measured_responses = phase_responses(
                                phase_layout["fetch"]
                            )
                        elif phased_oracle_protocol:
                            preparation_responses = measured.responses[:1]
                            preload_responses = measured.responses[1:prefix_count]
                            run_responses = measured.responses[
                                prefix_count : prefix_count + 1
                            ]
                            measured_responses = measured.responses[
                                prefix_count + 1 :
                            ]
                        else:
                            preparation_responses = measured.responses[:prefix_count]
                            preload_responses = []
                            run_responses = []
                            measured_responses = measured.responses[prefix_count:]
                        runtime_binding: list[int] | None = None
                        runtime_binding_error: ValueError | None = None
                        if stable_oracle_protocol and len(runtime_responses) == 1:
                            try:
                                runtime_binding = parse_pinned_runtime_binding(
                                    runtime_responses[0].output_bytes,
                                    expected_cpus=campaign["measurement"][
                                        "cpu_affinity"
                                    ],
                                )
                            except ValueError as exc:
                                runtime_binding_error = exc
                        warmup_output_digests: list[str] = []
                        warmup_preload_output_digests = [
                            hashlib.sha256(response.output_bytes).hexdigest()
                            for response in warmup_preload_responses
                        ]
                        output_digests = [
                            hashlib.sha256(response.output_bytes).hexdigest()
                            for response in measured_responses
                        ]
                        warmup_run_output_commitments: list[dict[str, Any]] = []
                        warmup_commitment_error: ValueError | None = None
                        if stable_oracle_protocol and len(warmup_run_responses) == 1:
                            try:
                                warmup_run_output_commitments = parse_snapshot_commitment(
                                    warmup_run_responses[0].output_bytes,
                                    expected_count=protocol[
                                        "warmup_requests_per_sample"
                                    ],
                                    expected_output_bytes=4
                                    * (1 << protocol["measurement_log"]),
                                )
                                warmup_output_digests = [
                                    commitment["sha256"]
                                    for commitment in warmup_run_output_commitments
                                ]
                            except ValueError as exc:
                                warmup_commitment_error = exc
                        run_output_commitments: list[dict[str, Any]] = []
                        commitment_error: ValueError | None = None
                        run_output_count: int | None = None
                        completion_error: ValueError | None = None
                        if (
                            phased_oracle_protocol
                            and not deferred_completion_protocol
                            and len(run_responses) == 1
                        ):
                            try:
                                run_output_commitments = parse_snapshot_commitment(
                                    run_responses[0].output_bytes,
                                    expected_count=protocol["requests_per_sample"],
                                    expected_output_bytes=4
                                    * (1 << protocol["measurement_log"]),
                                )
                            except ValueError as exc:
                                commitment_error = exc
                        elif deferred_completion_protocol and len(run_responses) == 1:
                            try:
                                run_output_count = parse_run_completion(
                                    run_responses[0].output_bytes,
                                    expected_count=protocol["requests_per_sample"],
                                )
                            except ValueError as exc:
                                completion_error = exc
                        measured_containment = measured.containment or {}
                        if paired_oracle_protocol:
                            worker_binding = {
                                "worker_sha256": measured.worker_sha256,
                                "source_content_sha256": _source_binding_for_timed_worker(
                                    timed_worker,
                                    baseline=baseline_source_binding,
                                    candidate=candidate_source_binding,
                                ),
                            }
                            retained_binding = oracle_measurement_evidence[
                                "worker_bindings"
                            ].setdefault(label, worker_binding)
                            if retained_binding != worker_binding:
                                raise OracleMeasurementFailure(
                                    "INFRASTRUCTURE_FAILED",
                                    "ORACLE_REFERENCE_WORKER_FAILURE",
                                    f"{label} worker identity changed during measurement",
                                )
                        phase_request_ids: dict[str, list[int]] | None = None
                        if stable_oracle_protocol:
                            assert phase_layout is not None

                            def phase_request(index: int) -> list[int]:
                                return [requests[index].request_id]

                            def phase_requests(bounds: list[int]) -> list[int]:
                                return [
                                    request.request_id
                                    for request in requests[bounds[0] : bounds[1]]
                                ]

                            phase_request_ids = {
                                "configure": phase_request(
                                    phase_layout["configure"]
                                ),
                                "warmup_prepare": phase_request(
                                    phase_layout["warmup_prepare"]
                                ),
                                "warmup_preload": phase_requests(
                                    phase_layout["warmup_preload"]
                                ),
                                "warmup_run": phase_request(
                                    phase_layout["warmup_run"]
                                ),
                                "prepare": phase_request(phase_layout["prepare"]),
                                "preload": phase_requests(
                                    phase_layout["preload"]
                                ),
                                "run": phase_request(phase_layout["run"]),
                                "fetch": phase_requests(phase_layout["fetch"]),
                            }
                        elif phased_oracle_protocol:
                            phase_request_ids = {
                                "prepare": [requests[0].request_id],
                                "preload": [
                                    request.request_id
                                    for request in requests[1:prefix_count]
                                ],
                                "run": [requests[prefix_count].request_id],
                                "fetch": [
                                    request.request_id
                                    for request in requests[prefix_count + 1 :]
                                ],
                            }
                        event_evidence = {
                            "event": len(oracle_measurement_evidence["events"]),
                            "sample_event": index,
                            "phase": phase,
                            "side": label,
                            "operation": operation,
                            "request_set": request_evidence,
                            "worker_sha256": measured.worker_sha256,
                            "status": measured.status,
                            "reason": measured.reason,
                            "setup_seconds": measured.setup_seconds,
                            **(
                                {
                                    "phase_request_ids": phase_request_ids,
                                    **(
                                        {"run_output_count": run_output_count}
                                        if deferred_completion_protocol
                                        else {
                                            "run_output_commitments": run_output_commitments
                                        }
                                    ),
                                    "timed_request_bytes": len(
                                        requests[prefix_count].input_bytes
                                    ),
                                    "timed_response_bytes": sum(
                                        len(response.output_bytes)
                                        for response in run_responses
                                    ),
                                }
                                if phased_oracle_protocol
                                else {}
                            ),
                            **(
                                {
                                    "runtime_binding": runtime_binding,
                                    "warmup_preparation_output_sha256": hashlib.sha256(
                                        warmup_preparation_responses[0].output_bytes
                                    ).hexdigest()
                                    if len(warmup_preparation_responses) == 1
                                    else None,
                                    **(
                                        {
                                            "warmup_preload_output_sha256": (
                                                warmup_preload_output_digests
                                            )
                                        }
                                        if deferred_completion_protocol
                                        else {}
                                    ),
                                    "warmup_run_output_commitments": warmup_run_output_commitments,
                                    "warmup_output_sha256": warmup_output_digests,
                                }
                                if stable_oracle_protocol
                                else {}
                            ),
                            **(
                                {
                                    "preparation_output_sha256": hashlib.sha256(
                                        preparation_responses[0].output_bytes
                                    ).hexdigest()
                                    if len(preparation_responses) == 1
                                    else None
                                }
                                if paired_oracle_protocol
                                else {}
                            ),
                            "wall_seconds": measured.wall_seconds,
                            "output_sha256": output_digests,
                            "containment": measured.containment,
                            "timing_boundary": (
                                timing_boundary
                                if paired_oracle_protocol
                                else measured_containment.get(
                                    "timing_boundary", timing_boundary
                                )
                            ),
                        }
                        if not paired_oracle_protocol:
                            event_evidence.pop("sample_event")
                            event_evidence.pop("operation")
                            event_evidence.pop("setup_seconds")
                        assert oracle_measurement_evidence is not None
                        oracle_measurement_evidence["events"].append(event_evidence)
                        if not evaluation_sources_unchanged():
                            raise OracleMeasurementFailure(
                                "REJECTED",
                                "EVALUATION_SOURCE_MUTATED",
                                f"{label} oracle worker mutated an evaluation source",
                            )
                        failure = _oracle_measurement_failure(
                            logical_label=label,
                            timed_worker=timed_worker,
                            status=measured.status,
                            reason=measured.reason,
                            response_statuses=[
                                response.status for response in measured.responses
                            ],
                            limit_failure=measured_containment.get("limit_failure"),
                        )
                        if failure is not None:
                            raise OracleMeasurementFailure(*failure)

                        if service_qualified_protocol:
                            service_failure = _baseline_timed_cpu_service_failure(
                                label=label,
                                phase=phase,
                                containment=measured_containment,
                                wall_seconds=measured.wall_seconds,
                                cpu_affinity=campaign["measurement"][
                                    "cpu_affinity"
                                ],
                                minimum_timed_seconds=protocol[
                                    "baseline_minimum_timed_seconds"
                                ],
                                minimum_utilization=campaign["measurement"][
                                    "timed_cpu_service"
                                ]["minimum_baseline_utilization"],
                            )
                            if service_failure is not None:
                                reason_code, detail = service_failure
                                raise OracleMeasurementFailure(
                                    "INFRASTRUCTURE_FAILED", reason_code, detail
                                )

                        def fail_worker_protocol(detail: str) -> NoReturn:
                            if timed_worker == "baseline":
                                raise OracleMeasurementFailure(
                                    "INFRASTRUCTURE_FAILED",
                                    "ORACLE_REFERENCE_WORKER_FAILURE",
                                    f"reference worker returned {detail}",
                                )
                            raise OracleMeasurementFailure(
                                "REJECTED",
                                "ORACLE_WORKER_PROTOCOL",
                                f"candidate worker returned {detail}",
                            )

                        if stable_oracle_protocol and (
                            runtime_binding_error is not None
                            or runtime_binding
                            != campaign["measurement"]["cpu_affinity"]
                        ):
                            fail_worker_protocol(
                                "an invalid pinned runtime binding"
                                + (
                                    f": {runtime_binding_error}"
                                    if runtime_binding_error is not None
                                    else ""
                                )
                            )
                        if stable_oracle_protocol and (
                            warmup_commitment_error is not None
                            or [
                                commitment["sha256"]
                                for commitment in warmup_run_output_commitments
                            ]
                            != warmup_output_digests
                        ):
                            detail = (
                                f"an invalid warmup snapshot commitment: {warmup_commitment_error}"
                                if warmup_commitment_error is not None
                                else "warmup bytes that contradict the committed snapshot"
                            )
                            fail_worker_protocol(detail)
                        if phased_oracle_protocol and (
                            (
                                deferred_completion_protocol
                                and (
                                    completion_error is not None
                                    or run_output_count
                                    != protocol["requests_per_sample"]
                                )
                            )
                            or (
                                not deferred_completion_protocol
                                and (
                                    commitment_error is not None
                                    or [
                                        commitment["sha256"]
                                        for commitment in run_output_commitments
                                    ]
                                    != output_digests
                                )
                            )
                        ):
                            detail = (
                                f"invalid run completion: {completion_error}"
                                if deferred_completion_protocol
                                and completion_error is not None
                                else "run completion contradicts the measured batch"
                                if deferred_completion_protocol
                                else f"invalid snapshot commitment: {commitment_error}"
                                if commitment_error is not None
                                else "fetched bytes contradict the timed snapshot commitment"
                            )
                            fail_worker_protocol(detail)
                        if paired_oracle_protocol and (
                            len(preparation_responses) != 1
                            or preparation_responses[0].output_bytes != b""
                            or (
                                phased_oracle_protocol
                                and (
                                    len(preload_responses)
                                    != protocol["requests_per_sample"]
                                    or any(
                                        response.output_bytes != b""
                                        for response in preload_responses
                                    )
                                    or len(run_responses) != 1
                                    or (
                                        run_output_count
                                        != protocol["requests_per_sample"]
                                        if deferred_completion_protocol
                                        else not run_output_commitments
                                    )
                                    or len(measured_responses)
                                    != protocol["requests_per_sample"]
                                )
                            )
                            or (
                                stable_oracle_protocol
                                and (
                                    len(runtime_responses) != 1
                                    or len(warmup_preparation_responses) != 1
                                    or warmup_preparation_responses[
                                        0
                                    ].output_bytes
                                    != b""
                                    or len(warmup_preload_responses)
                                    != protocol["warmup_requests_per_sample"]
                                    or any(
                                        response.output_bytes != b""
                                        for response in warmup_preload_responses
                                    )
                                    or len(warmup_run_responses) != 1
                                    or not warmup_run_output_commitments
                                )
                            )
                        ):
                            fail_worker_protocol(
                                "an invalid response shape for a prepared batch"
                            )
                        operation_values[operation] = (
                            measured.wall_seconds
                            * 1_000_000_000.0
                            / campaign["oracle_protocol"]["requests_per_sample"]
                        )
                        outputs[operation] = (
                            [warmup_run_responses[0].output_bytes]
                            if stable_oracle_protocol
                            and len(warmup_run_responses) == 1
                            else []
                        ) + [response.output_bytes for response in measured_responses]
                    metric_name = (
                        "oracle-worker:service-qualified-pinned-warm-preloaded-execution-ifft-plus-fft-log"
                        if service_qualified_protocol
                        else "oracle-worker:pinned-warm-preloaded-execution-ifft-plus-fft-log"
                        if deferred_completion_protocol
                        else "oracle-worker:pinned-warm-preloaded-ifft-plus-fft-log"
                        if stable_oracle_protocol
                        else "oracle-worker:preloaded-ifft-plus-fft-log"
                        if phased_oracle_protocol
                        else "oracle-worker:prepared-ifft-plus-fft-log"
                        if paired_oracle_protocol
                        else "oracle-worker:simd-ifft-log"
                    ) + (
                        f"{campaign['oracle_protocol']['measurement_log']}"
                    )
                    return sum(operation_values.values()), outputs, operation_values

                def require_matching_oracle_outputs(
                    baseline_outputs: dict[str, list[bytes]],
                    candidate_outputs: dict[str, list[bytes]],
                    context: str,
                ) -> None:
                    if baseline_outputs != candidate_outputs:
                        raise OracleMeasurementFailure(
                            "REJECTED",
                            "ORACLE_MISMATCH",
                            f"candidate output disagreed with baseline for {context}",
                        )

                def baseline_benchmark_is_healthy(index: int) -> bool:
                    diagnostic_argv = expand_command(
                        benchmark,
                        worktree=baseline,
                        target_dir=root / "baseline-target",
                        lab_root=lab_root,
                    )
                    diagnostic_log = attempt_dir / f"benchmark-{index:02d}-baseline-diagnostic.log"
                    diagnostic = run_retained_command(
                        diagnostic_argv,
                        cwd=baseline,
                        env=baseline_env,
                        timeout_seconds=timeout,
                        max_log_bytes=max_log,
                        log_path=diagnostic_log,
                        artifact_kind="diagnostic-log",
                    )
                    if diagnostic.timed_out or diagnostic.output_exceeded or diagnostic.returncode != 0:
                        return False
                    try:
                        parse_metric(diagnostic.output_tail)
                    except InfrastructureError:
                        return False
                    return True

                def measure(label: str, worktree: Path, target: Path, index: int) -> float:
                    if not evaluation_sources_unchanged():
                        raise CampaignError("evaluation source mutated before measurement")
                    argv = expand_command(benchmark, worktree=worktree, target_dir=target, lab_root=lab_root)
                    result["provenance"]["benchmark_commands"].append(argv)
                    log = attempt_dir / f"benchmark-{index:02d}-{label}.log"
                    if label == "candidate":
                        command_result = run_candidate_command(
                            argv,
                            cwd=worktree,
                            env=candidate_env,
                            timeout_seconds=timeout,
                            max_log_bytes=max_log,
                            log_path=log,
                            artifact_kind="benchmark-log",
                        )
                    else:
                        command_result = run_retained_command(
                            argv,
                            cwd=worktree,
                            env=baseline_env,
                            timeout_seconds=timeout,
                            max_log_bytes=max_log,
                            log_path=log,
                            artifact_kind="benchmark-log",
                        )
                    if command_result.timed_out or command_result.output_exceeded:
                        raise InfrastructureError(f"{label} benchmark exceeded a resource limit")
                    if command_result.returncode != 0:
                        if label == "candidate":
                            if command_result.returncode < 0:
                                raise InfrastructureError("candidate benchmark tool failed")
                            if not baseline_benchmark_is_healthy(index):
                                raise InfrastructureError("candidate and baseline benchmarks both failed")
                            raise CampaignError("candidate benchmark failed")
                        raise InfrastructureError("baseline benchmark failed")
                    try:
                        name, value = parse_metric(command_result.output_tail)
                    except InfrastructureError as exc:
                        if label == "candidate" and baseline_benchmark_is_healthy(index):
                            raise CampaignError("candidate benchmark emitted an invalid metric") from exc
                        raise
                    if not evaluation_sources_unchanged():
                        raise CampaignError("benchmark mutated an evaluation source")
                    nonlocal metric_name
                    if metric_name is not None and metric_name != name:
                        raise InfrastructureError("benchmark metric changed within an attempt")
                    metric_name = name
                    return value

                result["provenance"]["measurement_state"] = "MEASURED"
                result["provenance"]["measurement_started_at"] = (
                    dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z")
                )
                # Invariant (v3): measurement runs in mirrored blocks (ABBA BAAB BAAB
                # ABBA) with a quiet-host preflight before each block, so running second
                # cancels by construction and load drift is surfaced as a typed skip or
                # a cross-block disagreement, never as a candidate effect.
                v3_protocol = measurement.get("quiet_preflight") is True
                V3_BLOCKS = (
                    ("baseline", "candidate", "candidate", "baseline"),
                    ("candidate", "baseline", "baseline", "candidate"),
                    ("candidate", "baseline", "baseline", "candidate"),
                    ("baseline", "candidate", "candidate", "baseline"),
                ) if v3_protocol else ()
                block_detail: list[dict[str, Any]] = []
                event = 0
                measurement_events: list[tuple[int, str, float]] = []
                operation_measurement_events: list[
                    tuple[int, str, str, float]
                ] = []
                try:
                    quiet_host = measurement.get("quiet_host")
                    if v3_protocol and quiet_host is not None:
                        settle = _wait_for_measurement_quiet(root, quiet_host)
                        result["gates"].append(
                            {
                                "name": "measurement-settle",
                                "outcome": (
                                    "passed"
                                    if settle["quiet"]
                                    else "infrastructure_failed"
                                ),
                                "max_load_1m": quiet_host["max_load_1m"],
                                "required_consecutive_observations": quiet_host[
                                    "required_consecutive_observations"
                                ],
                                "elapsed_seconds": settle["elapsed_seconds"],
                                "observations": settle["observations"],
                            }
                        )
                        if not settle["quiet"]:
                            if oracle_campaign:
                                retain_oracle_measurement_evidence()
                            return finish("INFRASTRUCTURE_FAILED", "NOISY_HOST")
                    if oracle_campaign:
                        for warmup in range(measurement["warmup_runs"]):
                            request_streams = oracle_requests(event)
                            order = (
                                ("baseline", "candidate")
                                if warmup % 2 == 0
                                else ("candidate", "baseline")
                            )
                            outputs: dict[str, dict[str, list[bytes]]] = {}
                            for label in order:
                                _, outputs[label], _ = measure_oracle_worker(
                                    label,
                                    _oracle_measurement_target(
                                        root, label, _calibration_capability
                                    ),
                                    event,
                                    request_streams,
                                    "warmup",
                                )
                                event += 1
                            require_matching_oracle_outputs(
                                outputs["baseline"],
                                outputs["candidate"],
                                f"warmup {warmup}",
                            )

                        if v3_protocol:
                            for block_index, block in enumerate(V3_BLOCKS):
                                gate = _measurement_block_preflight(
                                    root, quiet_host
                                )
                                if not gate["quiet"]:
                                    failed_gate = {
                                        "name": "measurement-preflight",
                                        "outcome": "infrastructure_failed",
                                        "detail": gate["detail"],
                                        "block": block_index,
                                    }
                                    for key in (
                                        "load_1m",
                                        "builder_processes",
                                        "max_load_1m",
                                        "required_consecutive_observations",
                                        "elapsed_seconds",
                                        "observations",
                                    ):
                                        if key in gate:
                                            failed_gate[key] = gate[key]
                                    result["gates"].append(failed_gate)
                                    retain_oracle_measurement_evidence()
                                    return finish(
                                        "INFRASTRUCTURE_FAILED", "NOISY_HOST"
                                    )
                                _record_passing_measurement_preflight(
                                    result, gate, block_index
                                )
                                streams = [oracle_requests(event + pair) for pair in range(2)]
                                stream_results: list[
                                    dict[str, dict[str, list[bytes]]]
                                ] = [{}, {}]
                                block_samples: dict[str, list[float]] = {
                                    "baseline": [],
                                    "candidate": [],
                                }
                                for position, label in enumerate(block):
                                    stream_index = 0 if position < 2 else 1
                                    value, output_digests, operation_values = measure_oracle_worker(
                                        label,
                                        _oracle_measurement_target(
                                            root, label, _calibration_capability
                                        ),
                                        event,
                                        streams[stream_index],
                                        "measurement",
                                    )
                                    stream_results[stream_index][label] = output_digests
                                    block_samples[label].append(value)
                                    measurement_events.append((event, label, value))
                                    operation_measurement_events.extend(
                                        (event, label, operation, operation_value)
                                        for operation, operation_value in operation_values.items()
                                    )
                                    event += 1
                                for stream_index, outputs in enumerate(stream_results):
                                    require_matching_oracle_outputs(
                                        outputs["baseline"],
                                        outputs["candidate"],
                                        f"block {block_index} stream {stream_index}",
                                    )
                                block_baseline = statistics.median(
                                    block_samples["baseline"]
                                )
                                block_candidate = statistics.median(
                                    block_samples["candidate"]
                                )
                                block_detail.append(
                                    {
                                        "block": block_index,
                                        "baseline_median": block_baseline,
                                        "candidate_median": block_candidate,
                                    }
                                )
                        else:
                            for pair in range(measurement["pairs"]):
                                request_streams = oracle_requests(event)
                                order = (
                                    ("baseline", "candidate")
                                    if pair % 2 == 0
                                    else ("candidate", "baseline")
                                )
                                outputs = {}
                                for label in order:
                                    value, outputs[label], operation_values = measure_oracle_worker(
                                        label,
                                        _oracle_measurement_target(
                                            root, label, _calibration_capability
                                        ),
                                        event,
                                        request_streams,
                                        "measurement",
                                    )
                                    (baseline_samples if label == "baseline" else candidate_samples).append(value)
                                    operation_samples = (
                                        baseline_operation_samples
                                        if label == "baseline"
                                        else candidate_operation_samples
                                    )
                                    for operation, operation_value in operation_values.items():
                                        operation_samples[operation].append(operation_value)
                                    event += 1
                                require_matching_oracle_outputs(
                                    outputs["baseline"],
                                    outputs["candidate"],
                                    f"pair {pair}",
                                )
                        retain_oracle_measurement_evidence()
                        result["gates"].append(
                            {
                                "name": "oracle-worker-measurement",
                                "outcome": "passed",
                                "events": len(
                                    oracle_measurement_evidence["events"]
                                ),
                            }
                        )
                    else:
                        if v3_protocol:
                            for _ in range(measurement["warmup_runs"]):
                                measure("baseline", baseline, root / "baseline-target", event)
                                event += 1
                                measure("candidate", candidate, root / "candidate-target", event)
                                event += 1
                        for block_index, block in enumerate(
                            V3_BLOCKS if v3_protocol else ()
                        ):
                            gate = _measurement_block_preflight(root, quiet_host)
                            if not gate["quiet"]:
                                failed_gate = {
                                    "name": "measurement-preflight",
                                    "outcome": "infrastructure_failed",
                                    "detail": gate["detail"],
                                    "block": block_index,
                                }
                                for key in (
                                    "load_1m",
                                    "builder_processes",
                                    "max_load_1m",
                                    "required_consecutive_observations",
                                    "elapsed_seconds",
                                    "observations",
                                ):
                                    if key in gate:
                                        failed_gate[key] = gate[key]
                                result["gates"].append(failed_gate)
                                return finish(
                                    "INFRASTRUCTURE_FAILED", "NOISY_HOST"
                                )
                            _record_passing_measurement_preflight(
                                result, gate, block_index
                            )
                            block_samples = {"baseline": [], "candidate": []}
                            for label in block:
                                value = measure(
                                    label,
                                    baseline if label == "baseline" else candidate,
                                    root
                                    / (
                                        "baseline-target"
                                        if label == "baseline"
                                        else "candidate-target"
                                    ),
                                    event,
                                )
                                block_samples[label].append(value)
                                measurement_events.append((event, label, value))
                                event += 1
                            block_baseline = statistics.median(
                                block_samples["baseline"]
                            )
                            block_candidate = statistics.median(
                                block_samples["candidate"]
                            )
                            block_detail.append(
                                {
                                    "block": block_index,
                                    "baseline_median": block_baseline,
                                    "candidate_median": block_candidate,
                                }
                            )
                        if not v3_protocol:
                            for _ in range(measurement["warmup_runs"]):
                                measure("baseline", baseline, root / "baseline-target", event)
                                event += 1
                                measure("candidate", candidate, root / "candidate-target", event)
                                event += 1
                            for pair in range(measurement["pairs"]):
                                order = (
                                    ("baseline", "candidate")
                                    if pair % 2 == 0
                                    else ("candidate", "baseline")
                                )
                                for label in order:
                                    if label == "baseline":
                                        baseline_samples.append(
                                            measure(
                                                label,
                                                baseline,
                                                root / "baseline-target",
                                                event,
                                            )
                                        )
                                    else:
                                        candidate_samples.append(
                                            measure(
                                                label,
                                                candidate,
                                                root / "candidate-target",
                                                event,
                                            )
                                        )
                                    event += 1
                except OracleMeasurementFailure:
                    retain_oracle_measurement_evidence()
                    raise
                # Export the per-event samples in event order for the existing
                # sample-replay verification path.
                measurement_events.sort()
                for _, label, value in measurement_events:
                    (baseline_samples if label == "baseline" else candidate_samples).append(value)
                operation_measurement_events.sort()
                for _, label, operation, value in operation_measurement_events:
                    operation_samples = (
                        baseline_operation_samples
                        if label == "baseline"
                        else candidate_operation_samples
                    )
                    operation_samples[operation].append(value)
                result["provenance"]["measurement_completed_at"] = (
                    dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z")
                )

                baseline_median = statistics.median(baseline_samples)
                candidate_median = statistics.median(candidate_samples)
                baseline_rmad = relative_mad(baseline_samples)
                candidate_rmad = relative_mad(candidate_samples)
                side_stable = (
                    baseline_rmad <= measurement["max_relative_mad"]
                    and candidate_rmad <= measurement["max_relative_mad"]
                )
                operation_detail: dict[str, dict[str, Any]] = {}
                operations_stable = True
                if paired_oracle_protocol:
                    for operation in campaign["oracle_protocol"]["operations"]:
                        operation_baseline = baseline_operation_samples[operation]
                        operation_candidate = candidate_operation_samples[operation]
                        operation_baseline_median = statistics.median(
                            operation_baseline
                        )
                        operation_candidate_median = statistics.median(
                            operation_candidate
                        )
                        operation_baseline_rmad = relative_mad(operation_baseline)
                        operation_candidate_rmad = relative_mad(operation_candidate)
                        operation_stable = (
                            operation_baseline_rmad
                            <= measurement["max_relative_mad"]
                            and operation_candidate_rmad
                            <= measurement["max_relative_mad"]
                        )
                        operation_block_detail: list[dict[str, Any]] = []
                        operation_cross_block_agreement: float | None = None
                        operation_geomean_ratio: float | None = None
                        if v3_protocol and operation_stable:
                            operation_block_ratios: list[float] = []
                            for block in range(4):
                                block_baseline = statistics.median(
                                    operation_baseline[block * 2 : block * 2 + 2]
                                )
                                block_candidate = statistics.median(
                                    operation_candidate[block * 2 : block * 2 + 2]
                                )
                                ratio = block_candidate / block_baseline
                                operation_block_ratios.append(ratio)
                                operation_block_detail.append(
                                    {
                                        "block": block,
                                        "baseline_median": block_baseline,
                                        "candidate_median": block_candidate,
                                        "ratio": ratio,
                                    }
                                )
                            operation_geomean_ratio = math.prod(
                                operation_block_ratios
                            ) ** 0.25
                            operation_cross_block_agreement = max(
                                abs(ratio / operation_geomean_ratio - 1)
                                for ratio in operation_block_ratios
                            )
                            operation_stable = (
                                operation_cross_block_agreement
                                <= measurement.get(
                                    "cross_block_max_deviation", 0.08
                                )
                            )
                        operation_speedup = (
                            1.0 / operation_geomean_ratio
                            if v3_protocol
                            and operation_stable
                            and operation_geomean_ratio
                            and operation_geomean_ratio > 0
                            else operation_baseline_median
                            / operation_candidate_median
                            if operation_stable
                            else None
                        )
                        operation_detail[operation] = {
                            "baseline_samples": operation_baseline,
                            "candidate_samples": operation_candidate,
                            "baseline_median": operation_baseline_median,
                            "candidate_median": operation_candidate_median,
                            "baseline_relative_mad": operation_baseline_rmad,
                            "candidate_relative_mad": operation_candidate_rmad,
                            "stable": operation_stable,
                            "speedup": operation_speedup,
                            **(
                                {
                                    "cross_block_detail": operation_block_detail,
                                    "cross_block_agreement": operation_cross_block_agreement,
                                }
                                if v3_protocol and operation_stable
                                else {}
                            ),
                        }
                        operations_stable = operations_stable and operation_stable
                geomean_ratio: float | None = None
                cross_block_agreement: float | None = None
                stable = side_stable and operations_stable
                if v3_protocol and stable:
                    block_ratios = [
                        block["candidate_median"] / block["baseline_median"]
                        for block in block_detail
                    ]
                    geomean_ratio = math.prod(block_ratios) ** (
                        1.0 / len(block_ratios)
                    )
                    cross_block_agreement = max(
                        abs(ratio / geomean_ratio - 1) for ratio in block_ratios
                    )
                    stable = operations_stable and (
                        cross_block_agreement
                        <= measurement.get("cross_block_max_deviation", 0.08)
                    )
                    if stable:
                        block_detail = [
                            {**block, "ratio": ratio}
                            for block, ratio in zip(
                                block_detail, block_ratios, strict=True
                            )
                        ]
                # The v3 statistic is the geometric mean of mirrored block ratios:
                # the reciprocal of the candidate-side slowdown. Using the pooled
                # medians only when the block structure is absent keeps older
                # fixtures running.
                speedup = (
                    (1.0 / geomean_ratio)
                    if v3_protocol and stable and geomean_ratio and geomean_ratio > 0
                    else (baseline_median / candidate_median if stable else None)
                )
                result["measurement"] = {
                    "metric": metric_name,
                    "unit": "ns",
                    "baseline_samples": baseline_samples,
                    "candidate_samples": candidate_samples,
                    "baseline_median": baseline_median,
                    "candidate_median": candidate_median,
                    "baseline_relative_mad": baseline_rmad,
                    "candidate_relative_mad": candidate_rmad,
                    "stable": stable,
                    "speedup": speedup,
                    **(
                        {"operation_detail": operation_detail}
                        if paired_oracle_protocol
                        else {}
                    ),
                }
                if v3_protocol and stable:
                    result["measurement"]["cross_block_detail"] = block_detail
                    result["measurement"]["cross_block_agreement"] = (
                        cross_block_agreement
                    )
                elif v3_protocol:
                    # An unstable attempt keeps its samples and typed reason only.
                    pass
                result["gates"].append({"name": "paired-measurement", "outcome": "passed" if stable else "infrastructure_failed"})
                if not stable:
                    return finish("INFRASTRUCTURE_FAILED", "UNSTABLE_MEASUREMENT")
                operation_floors_cleared = not paired_oracle_protocol or all(
                    operation_detail[operation]["speedup"] is not None
                    and operation_detail[operation]["speedup"]
                    >= measurement["per_operation_minimum_speedup"][operation]
                    for operation in campaign["oracle_protocol"].get(
                        "operations", []
                    )
                )
                if (
                    speedup is not None
                    and speedup >= measurement["minimum_speedup"]
                    and operation_floors_cleared
                ):
                    return finish("RESEARCH_CANDIDATE", "IMPROVEMENT_FLOOR_CLEARED")
                return finish("VALID_NOT_FASTER", "IMPROVEMENT_FLOOR_NOT_CLEARED")
            finally:
                for worktree in (candidate, baseline):
                    git(source, "worktree", "remove", "--force", str(worktree), check=False)
    except OracleMeasurementFailure as exc:
        result["gates"].append(
            {
                "name": "oracle-worker-measurement",
                "outcome": (
                    "failed"
                    if exc.status == "REJECTED"
                    else "infrastructure_failed"
                ),
                "detail": exc.detail,
            }
        )
        return finish(exc.status, exc.reason_code)
    except EvaluationSourceMutationError as exc:
        result["gates"].append(
            {"name": "source-integrity", "outcome": "failed", "detail": str(exc)}
        )
        return finish("REJECTED", "EVALUATION_SOURCE_MUTATED")
    except CampaignError as exc:
        result["gates"].append({"name": "candidate", "outcome": "failed", "detail": str(exc)})
        return finish("REJECTED", "CANDIDATE_EXECUTION_FAILED")
    except (InfrastructureError, OSError, subprocess.SubprocessError) as exc:
        result["gates"].append({"name": "infrastructure", "outcome": "failed", "detail": str(exc)})
        return finish("INFRASTRUCTURE_FAILED", "RUNNER_FAILED")
    except Exception as exc:  # noqa: BLE001 - terminal boundary for panic-equivalent failures
        result["gates"].append(
            {"name": "infrastructure", "outcome": "failed", "detail": f"{type(exc).__name__}: {exc}"}
        )
        return finish("INFRASTRUCTURE_FAILED", "UNEXPECTED_RUNNER_FAILURE")


def redact_site_local_paths(value: Any) -> Any:
    """Return a deep copy with host-local absolute paths reduced to basenames.

    The site is a public view, not retained evidence: the retained artifacts keep the
    true tool paths they pin, while the view never discloses machine-local layout.
    """
    return redact_host_local_paths(value)


def _latest_utc_timestamp(values: Sequence[str]) -> str:
    parsed: list[dt.datetime] = []
    for value in values:
        if not isinstance(value, str) or RFC3339_UTC_RE.fullmatch(value) is None:
            raise CampaignError("site source time must be a UTC RFC3339 timestamp")
        try:
            instant = dt.datetime.fromisoformat(value[:-1] + "+00:00")
        except ValueError as exc:
            raise CampaignError("site source time is not valid RFC3339") from exc
        if instant.tzinfo != dt.timezone.utc:
            raise CampaignError("site source time must be UTC")
        parsed.append(instant)
    latest = max(parsed, default=dt.datetime(1970, 1, 1, tzinfo=dt.timezone.utc))
    return latest.isoformat(timespec="auto").replace("+00:00", "Z")


def classify_research_graph_evidence(
    research_records: Sequence[dict[str, Any]], results: Sequence[dict[str, Any]]
) -> str:
    """Classify only the retained attempts referenced by the research graph."""
    if not research_records:
        return "NO_RESEARCH_GRAPH"
    graph_attempt_ids = {
        record["payload"]["attempt_id"]
        for record in research_records
        if record["record_type"] in {"EXPERIMENT", "REPRODUCTION"}
    }
    graph_evidence_classes = {
        result["evidence_class"]
        for result in results
        if result["attempt_id"] in graph_attempt_ids
    }
    if len(graph_evidence_classes) > 1:
        raise CampaignError("research graph mixes fixture and retained attempt evidence")
    if not graph_attempt_ids:
        return "UNMEASURED_RESEARCH_GRAPH"
    if not graph_evidence_classes:
        raise CampaignError("research graph attempt evidence is missing from retained results")
    return (
        "DEMONSTRATION_FIXTURE"
        if graph_evidence_classes == {"DEMONSTRATION_FIXTURE"}
        else "RETAINED_RESEARCH_GRAPH"
    )


def validate_results_for_campaign(
    campaign: dict[str, Any],
    results: Sequence[dict[str, Any]],
    artifacts_root: Path,
    oracle_request_inventory: set[tuple[str, ...]] | None = None,
    freeze_receipt_digest: str | None = None,
    source: Path | None = None,
) -> None:
    if campaign.get("activation", {}).get("state") == "CALIBRATION_REQUIRED":
        from .campaign_freeze import FROZEN_LINUX_X86_CAMPAIGNS

        anchor = FROZEN_LINUX_X86_CAMPAIGNS.get(campaign["campaign_id"])
        campaign_digest = sha256_bytes(canonical_json_bytes(campaign))
        if anchor is None or campaign_digest != anchor["campaign_digest"]:
            raise CampaignError("formal result campaign lacks reviewed trust anchors")
        if (
            freeze_receipt_digest is not None
            and freeze_receipt_digest != anchor["receipt_digest"]
        ):
            raise CampaignError("formal result receipt lacks reviewed trust anchors")
    _validate_results_for_campaign(
        campaign,
        results,
        artifacts_root,
        oracle_request_inventory,
        freeze_receipt_digest,
        source,
        calibration_result=False,
    )


def _validate_calibration_result_for_campaign(
    campaign: dict[str, Any],
    result: dict[str, Any],
    artifacts_root: Path,
    oracle_request_inventory: set[tuple[str, ...]] | None = None,
    source: Path | None = None,
    *,
    preview_result: bool = False,
) -> None:
    """Validate one evaluator-owned calibration result in trusted replay context."""
    _validate_results_for_campaign(
        campaign,
        [result],
        artifacts_root,
        oracle_request_inventory,
        None,
        source,
        calibration_result=True,
        calibration_preview_result=preview_result,
    )


def _validate_results_for_campaign(
    campaign: dict[str, Any],
    results: Sequence[dict[str, Any]],
    artifacts_root: Path,
    oracle_request_inventory: set[tuple[str, ...]] | None,
    freeze_receipt_digest: str | None,
    source: Path | None,
    *,
    calibration_result: bool,
    calibration_preview_result: bool = False,
) -> None:
    """Establish the retained-result invariant before downstream use.

    Successful return guarantees that every result belongs to the active
    campaign and digest, its measurement claim is semantically valid under that
    campaign, and every referenced retained artifact has been byte-verified.
    """
    expected_digest = sha256_bytes(canonical_json_bytes(campaign))
    expected_edit_policy = edit_policy_digest(campaign)
    current_runner_files = (
        oracle_runner_identity_files(campaign)
        if "oracle" in campaign["commands"]
        else RUNNER_IDENTITY_FILES
    )
    request_inventory = (
        oracle_request_inventory
        if oracle_request_inventory is not None
        else set()
    )
    for result in results:
        if result["campaign_id"] != campaign["campaign_id"]:
            raise CampaignError("result belongs to a different campaign")
        if result["campaign_digest"] != expected_digest:
            raise CampaignError("result uses a stale campaign digest")
        runner_files = set(result["runner"]["files"])
        expected_runner_files = (
            LEGACY_RUNNER_IDENTITY_FILES
            if result["evidence_class"] == "DEMONSTRATION_FIXTURE"
            and runner_files == set(LEGACY_RUNNER_IDENTITY_FILES)
            else current_runner_files
        )
        _validate_source_file_set_identity(result["runner"], expected_runner_files, "campaign runner")
        if "edit_policy_version" in campaign and result["schema_version"] != RESULT_SCHEMA_VERSION:
            raise CampaignError("legacy schema rows cannot export under a versioned campaign")
        if result["schema_version"] == RESULT_SCHEMA_VERSION and (
            result["edit_policy_version"] != campaign.get("edit_policy_version", "unversioned")
            or result["edit_policy_digest"] != expected_edit_policy
        ):
            raise CampaignError("result edit policy contradicts the campaign")
        validate_measurement_claim(result, campaign)
        verify_result_artifacts(
            result,
            campaign,
            artifacts_root,
            request_inventory,
            freeze_receipt_digest,
            source,
            _calibration_result=calibration_result,
            _calibration_preview_result=calibration_preview_result,
        )


def export_site(
    campaign_path: Path,
    results_path: Path,
    output_path: Path,
    profile_path: Path | None = None,
    artifacts_root: Path | None = None,
    research_graph_path: Path | None = None,
    source_path: Path | None = None,
) -> dict[str, Any]:
    campaign = validate_campaign(load_json(campaign_path))
    results = load_results(results_path)
    expected_digest = sha256_bytes(canonical_json_bytes(campaign))
    if artifacts_root is None:
        raise CampaignError("artifact root is required for export")
    freeze_receipt_digest = None
    if campaign.get("activation", {}).get("state") == "CALIBRATION_REQUIRED":
        from .campaign_freeze import _validate_receipt

        receipt = _validate_receipt(
            campaign,
            load_json(campaign_path.resolve().parent / "freeze-receipt.json"),
        )
        freeze_receipt_digest = receipt["receipt_digest"]
    validate_results_for_campaign(
        campaign,
        results,
        artifacts_root,
        freeze_receipt_digest=freeze_receipt_digest,
        source=source_path,
    )
    improvement_floor = campaign["measurement"]["minimum_speedup"]
    for result in results:
        measurement = result["measurement"]
        speedup = measurement.get("speedup") if isinstance(measurement, dict) else None
        stable = measurement.get("stable") if isinstance(measurement, dict) else None
        operation_floors = campaign["measurement"].get(
            "per_operation_minimum_speedup"
        )
        operation_detail = (
            measurement.get("operation_detail")
            if isinstance(measurement, dict)
            else None
        )
        operation_policy_cleared = operation_floors is None or (
            isinstance(operation_detail, dict)
            and all(
                isinstance(operation_detail.get(operation), dict)
                and operation_detail[operation].get("stable") is True
                and isinstance(operation_detail[operation].get("speedup"), (int, float))
                and operation_detail[operation]["speedup"] >= floor
                for operation, floor in operation_floors.items()
            )
        )
        if result["status"] == "RESEARCH_CANDIDATE":
            if (
                stable is not True
                or not isinstance(speedup, (int, float))
                or speedup < improvement_floor
                or not operation_policy_cleared
            ):
                raise CampaignError("research candidate contradicts measurement policy")
        if result["status"] == "VALID_NOT_FASTER":
            if (
                stable is not True
                or not isinstance(speedup, (int, float))
                or (speedup >= improvement_floor and operation_policy_cleared)
            ):
                raise CampaignError("valid-not-faster result contradicts measurement policy")
        if stable is False and speedup is not None:
            raise CampaignError("unstable measurement must suppress its speedup")
    profile = validate_profile(load_json(profile_path), campaign, profile_path.parent) if profile_path else None
    from .research_graph import with_store_attempts

    attempts = (with_store_attempts(results, research_graph_path)
                if research_graph_path is not None else results)
    research_records = (
        load_research_graph(research_graph_path, campaign, attempts)
        if research_graph_path is not None
        else []
    )
    graph_evidence_class = classify_research_graph_evidence(
        research_records, attempts
    )
    research_graph = redact_site_local_paths(
        site_research_graph(research_records, evidence_class=graph_evidence_class)
    )
    source_times = [result["created_at"] for result in results]
    if isinstance(profile, dict) and isinstance(profile.get("measurement_completed_at"), str):
        source_times.append(profile["measurement_completed_at"])
    source_times.extend(record["admitted_at"] for record in research_records)
    payload = {
        "schema_version": 3,
        "generated_at": _latest_utc_timestamp(source_times),
        "truth_label": "RESEARCH_ONLY_NOT_PROMOTED",
        "campaign": {
            "campaign_id": campaign["campaign_id"],
            "title": campaign["title"],
            "upstream": campaign["upstream"],
            "challenge": campaign["challenge"],
            "measurement_policy": campaign["measurement"],
            "digest": expected_digest,
        },
        "profile": redact_site_local_paths(profile) if profile is not None else None,
        "performance_summary": _site_performance_summary(results),
        "research_graph": research_graph,
        "attempts": [
            redact_site_local_paths(result)
            for result in sorted(results, key=lambda item: (item["created_at"], item["attempt_id"]), reverse=True)
        ],
    }
    # Whole-proof attempts (internal #343) are not Season 1 attempts: they are published apart and
    # only when the graph binds one, so a projection without them keeps its bytes.
    bound = {record["payload"]["attempt_id"] for record in research_records
             if record["record_type"] == "EXPERIMENT"}
    whole_proof = sorted((attempt for attempt in attempts
                          if is_whole_proof(attempt) and attempt["attempt_id"] in bound),
                         key=lambda item: (item["created_at"], item["attempt_id"]), reverse=True)
    if whole_proof:
        payload["whole_proof_attempts"] = whole_proof
    output_path.parent.mkdir(parents=True, exist_ok=True)
    temporary = output_path.with_name(f".{output_path.name}.{os.getpid()}.tmp")
    try:
        with temporary.open("wb") as handle:
            handle.write(canonical_json_bytes(payload))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, output_path)
    finally:
        temporary.unlink(missing_ok=True)
    return payload


def _site_performance_summary(
    results: Sequence[dict[str, Any]],
) -> dict[str, Any]:
    eligible: list[dict[str, Any]] = []
    for result in results:
        measurement = result.get("measurement")
        if result.get("status") not in {"RESEARCH_CANDIDATE", "VALID_NOT_FASTER"}:
            continue
        if not isinstance(measurement, dict) or measurement.get("stable") is not True:
            continue
        speedup = measurement.get("speedup")
        if not _is_finite_number(speedup):
            continue
        gates = result.get("gates")
        if not isinstance(gates, list) or not gates or any(
            gate.get("outcome") != "passed" for gate in gates
        ):
            continue
        eligible.append(result)

    if not eligible:
        return {"best_measured": None}
    best = max(
        eligible,
        key=lambda item: (
            item["measurement"]["speedup"],
            item["created_at"],
            item["attempt_id"],
        ),
    )
    return {
        "best_measured": {
            "attempt_id": best["attempt_id"],
            "speedup": best["measurement"]["speedup"],
            "status": best["status"],
        }
    }

"""Fixed reviewed-candidate runner for the hosted evaluator dispatcher.

This module turns one dispatcher-owned assignment into the existing frozen
discovery result. It does not authenticate to the hosted control plane, admit
submissions, publish graph records, or promote candidates.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from contextlib import contextmanager, nullcontext
from pathlib import Path
from typing import Any, Callable

from .core import (
    _HOSTED_IDENTITY_CAPABILITY,
    AGENT_MODEL_RE,
    CampaignError,
    canonical_json_bytes,
    clean_environment,
    find_tool,
    load_json,
    run_candidate,
    sha256_bytes,
    validate_campaign,
    validate_measurement_claim,
    validate_result,
    verify_source,
)
from .candidate_command import CandidateCommandSandbox
from .evaluator_artifacts import (
    MAX_PRIVATE_ARTIFACT_COUNT,
    MAX_PRIVATE_ARTIFACT_TOTAL_BYTES,
    private_artifact_limit,
    require_campaign_evidence_capacity,
)


MAX_REQUEST_BYTES = 2 * 1024 * 1024
DEFAULT_LAB_ROOT = Path("/opt/provably-fast/evaluator/research/discovery")
DEFAULT_CAMPAIGN_PATH = Path(
    "/var/lib/provably-fast/calibration/campaigns/"
    "stwo-simd-kernel-linux-x86-v1/campaign.json"
)
DEFAULT_SOURCE_PATH = Path("/var/lib/provably-fast/runtime/proving")
DEFAULT_ACTIVATION_PUBLIC_KEY_PATH = Path(
    "/etc/provably-fast/activation/linux-x86-activation.pub"
)
DEFAULT_CONTAINMENT_WORKSPACE = Path("/run/provably-fast/oracle")
DEFAULT_BUILD_WORKSPACE_ROOT = Path("/run/provably-fast/builds")
DEFAULT_TOOLCHAIN_HOME = Path("/opt/provably-fast/toolchains")
SOURCE_SPARSE_PATTERNS = ("/*", "!/.codex/")

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
SAFE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
EARLY_REJECTION_REASONS = frozenset({
    "EDIT_SURFACE_VIOLATION",
    "INERT_PATCH_EMPTY",
    "INERT_PATCH_SELF_CANCELING",
    "INERT_PATCH_WHITESPACE_ONLY",
    "PATCH_APPLY_FAILED",
})


class CandidateRunnerError(RuntimeError):
    pass


@contextmanager
def _private_source_clone(source: Path, root: Path, campaign: dict[str, Any]):
    """Keep Git writes private and preserve the installed source exclusion."""
    commit = campaign["upstream"]["commit"]
    repository = campaign["upstream"]["repository"]
    verify_source(source, commit, repository)
    environment = clean_environment({})
    git = str(find_tool("git"))
    sparse = subprocess.run(
        [git, "-C", str(source), "sparse-checkout", "list"],
        env=environment, stdin=subprocess.DEVNULL, capture_output=True,
        text=True, timeout=30,
    )
    if sparse.returncode != 0 or sparse.stdout.splitlines() != list(SOURCE_SPARSE_PATTERNS):
        raise CandidateRunnerError("reviewed source sparse policy is unavailable")
    with tempfile.TemporaryDirectory(prefix="candidate-source-", dir=root) as temporary:
        clone = Path(temporary) / "source"
        commands = (
            [git, "-c", "core.hooksPath=/dev/null", "clone", "--local",
             "--no-hardlinks", "--no-checkout", "--quiet", "--", str(source), str(clone)],
            [git, "-C", str(clone), "sparse-checkout", "set", "--no-cone",
             *SOURCE_SPARSE_PATTERNS],
            [git, "-C", str(clone), "remote", "set-url", "origin", repository],
            [git, "-c", "core.hooksPath=/dev/null", "-C", str(clone),
             "checkout", "--detach", "--quiet", commit],
        )
        for command in commands:
            completed = subprocess.run(command, env=environment, stdin=subprocess.DEVNULL,
                                       capture_output=True, text=True, timeout=180)
            if completed.returncode != 0:
                raise CandidateRunnerError("private candidate source could not be prepared")
        verify_source(clone, commit, repository)
        if (clone / ".codex").exists() or (clone / ".codex").is_symlink():
            raise CandidateRunnerError("private candidate source restored excluded metadata")
        yield clone


def _exact_object(value: Any, keys: set[str], context: str) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != keys:
        raise CandidateRunnerError(f"{context} has an invalid shape")
    return value


def _sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _read_private_file(
    path: Path, *, maximum: int, minimum: int = 1
) -> tuple[bytes, os.stat_result]:
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
        try:
            metadata = os.fstat(descriptor)
            if (
                not stat.S_ISREG(metadata.st_mode)
                or metadata.st_uid != os.geteuid()
                or metadata.st_nlink != 1
                or metadata.st_mode & 0o077
            ):
                raise CandidateRunnerError("runner private file metadata is invalid")
            if not minimum <= metadata.st_size <= maximum:
                raise CandidateRunnerError(
                    f"EVIDENCE_FILE_SIZE_INVALID: bytes={metadata.st_size}; "
                    f"minimum={minimum}; maximum={maximum}"
                )
            chunks = []
            remaining = metadata.st_size
            while remaining:
                chunk = os.read(descriptor, min(remaining, 1024 * 1024))
                if not chunk:
                    raise CandidateRunnerError("runner private file bytes changed")
                chunks.append(chunk)
                remaining -= len(chunk)
            if os.read(descriptor, 1):
                raise CandidateRunnerError("runner private file bytes changed")
            after = os.fstat(descriptor)
            if (
                metadata.st_dev, metadata.st_ino, metadata.st_mode, metadata.st_uid,
                metadata.st_nlink, metadata.st_size, metadata.st_mtime_ns,
            ) != (
                after.st_dev, after.st_ino, after.st_mode, after.st_uid,
                after.st_nlink, after.st_size, after.st_mtime_ns,
            ):
                raise CandidateRunnerError("runner private file bytes changed")
            return b"".join(chunks), metadata
        finally:
            os.close(descriptor)
    except CandidateRunnerError:
        raise
    except OSError as exc:
        raise CandidateRunnerError("runner private file is unavailable") from exc


def _input_digest(job: dict[str, Any], result: dict[str, Any], state: str) -> str:
    return _sha256(canonical_json_bytes({
        "schema_version": 1,
        "job_id": job["job_id"],
        "submission_id": job["submission_id"],
        "attempt_number": job["attempt_number"],
        "fence": job["fence"],
        "patch_digest": result["patch_digest"],
        "result_record_digest": result["record_digest"],
        "state": state,
    }))


def _private_artifacts(root: Path, result: dict[str, Any]) -> list[dict[str, Any]]:
    canonical_result = canonical_json_bytes(result)
    declared_digests = {
        f"candidate-evidence/{artifact['path']}": artifact["sha256"]
        for artifact in result["artifacts"]
    }
    names = {
        "results.jsonl",
        f"candidate-evidence/{result['attempt_id']}/result.json",
    }
    for artifact in result["artifacts"]:
        names.add(f"candidate-evidence/{artifact['path']}")
    if len(names) > MAX_PRIVATE_ARTIFACT_COUNT:
        raise CandidateRunnerError("candidate private artifact count exceeded")
    retained = []
    total = 0
    for name in sorted(names):
        relative = Path(name)
        if (
            relative.is_absolute()
            or relative.as_posix() != name
            or not relative.parts
            or any(part in {"", ".", ".."} for part in relative.parts)
        ):
            raise CandidateRunnerError("candidate private artifact path is invalid")
        path = root / relative
        parent = path.parent.resolve(strict=True)
        if parent != root and root not in parent.parents:
            raise CandidateRunnerError("candidate private artifact path escaped")
        current = root
        for part in relative.parts[:-1]:
            current = current / part
            if current.is_symlink():
                raise CandidateRunnerError("candidate private artifact path is invalid")
        value, metadata = _read_private_file(
            path, maximum=min(private_artifact_limit(name),
                              MAX_PRIVATE_ARTIFACT_TOTAL_BYTES - total), minimum=0
        )
        if name in {"results.jsonl", f"candidate-evidence/{result['attempt_id']}/result.json"}:
            if value != canonical_result:
                raise CandidateRunnerError("candidate private result record changed")
        elif _sha256(value) != declared_digests[name]:
            raise CandidateRunnerError("candidate private artifact bytes changed")
        total += metadata.st_size
        if total > MAX_PRIVATE_ARTIFACT_TOTAL_BYTES:
            raise CandidateRunnerError("candidate private artifact bytes exceeded")
        retained.append({
            "name": name,
            "byte_length": metadata.st_size,
            "digest": _sha256(value),
        })
    return retained


def _validate_private_input(request: Any, *, cwd: Path) -> tuple[dict[str, Any], dict[str, Any], Path, Path]:
    request = _exact_object(
        request, {"schema_version", "job", "submission", "evidence_root"},
        "runner request",
    )
    if request["schema_version"] != 1:
        raise CandidateRunnerError("runner request schema is unsupported")
    job = request["job"]
    required_job = {
        "schema_version", "job_id", "submission_id", "campaign_id",
        "campaign_digest", "policy_version", "state", "state_version",
        "attempt_number", "fence", "lease_expires_at", "readiness_digest",
        "deployment_digest", "provenance_digest", "idempotent_replay",
    }
    job = _exact_object(job, required_job, "runner job")
    if (
        job["schema_version"] != 1
        or job["state"] != "BUILDING"
        or job["policy_version"] != "reviewed-fast-path-v1"
        or not SAFE_ID_RE.fullmatch(str(job["job_id"]))
        or not SAFE_ID_RE.fullmatch(str(job["submission_id"]))
        or not SAFE_ID_RE.fullmatch(str(job["campaign_id"]))
        or not SHA256_RE.fullmatch(str(job["campaign_digest"]))
        or not SHA256_RE.fullmatch(str(job["readiness_digest"]))
        or not SHA256_RE.fullmatch(str(job["deployment_digest"]))
        or not SHA256_RE.fullmatch(str(job["provenance_digest"]))
        or type(job["state_version"]) is not int
        or job["state_version"] < 1
        or type(job["attempt_number"]) is not int
        or job["attempt_number"] < 1
        or type(job["fence"]) is not int
        or job["fence"] < 1
        or type(job["lease_expires_at"]) is not int
        or job["lease_expires_at"] < 1
        or type(job["idempotent_replay"]) is not bool
    ):
        raise CandidateRunnerError("runner job identity is invalid")
    submission = _exact_object(request["submission"], {
        "patch_digest", "patch_size", "patch_base64", "changed_paths", "parents",
        "proposal_id", "agent", "model", "patch_path",
    }, "runner submission")
    if (
        submission["patch_base64"] is not None
        or not SHA256_RE.fullmatch(str(submission["patch_digest"]))
        or type(submission["patch_size"]) is not int
        or not 1 <= submission["patch_size"] <= 1_048_576
        or not isinstance(submission["changed_paths"], list)
        or not 1 <= len(submission["changed_paths"]) <= 256
        or submission["changed_paths"] != sorted(set(submission["changed_paths"]))
        or not all(
            isinstance(path, str)
            and 1 <= len(path) <= 512
            and not path.startswith("/")
            and ".." not in Path(path).parts
            for path in submission["changed_paths"]
        )
        or not isinstance(submission["parents"], list)
        or len(submission["parents"]) > 8
        or not all(isinstance(parent, str) and SAFE_ID_RE.fullmatch(parent)
                   for parent in submission["parents"])
        or submission["proposal_id"] is not None
        and (not isinstance(submission["proposal_id"], str)
             or not SAFE_ID_RE.fullmatch(submission["proposal_id"]))
        or any(
            value is not None and (not isinstance(value, str) or len(value) > 128)
            for value in (submission["agent"], submission["model"])
        )
    ):
        raise CandidateRunnerError("runner submission identity is invalid")

    root = Path(request["evidence_root"])
    if not root.is_absolute() or root.is_symlink():
        raise CandidateRunnerError("runner evidence root is invalid")
    root = root.resolve(strict=True)
    root_metadata = root.stat()
    if (
        not stat.S_ISDIR(root_metadata.st_mode)
        or root_metadata.st_uid != os.geteuid()
        or root_metadata.st_mode & 0o077
        or root != cwd.resolve(strict=True)
    ):
        raise CandidateRunnerError("runner evidence root is invalid")
    patch = Path(submission["patch_path"])
    if not patch.is_absolute() or patch.is_symlink() or patch.parent.resolve(strict=True) != root:
        raise CandidateRunnerError("runner patch path is invalid")
    patch_bytes, metadata = _read_private_file(patch, maximum=1_048_576)
    if metadata.st_size != submission["patch_size"]:
        raise CandidateRunnerError("runner patch metadata is invalid")
    if _sha256(patch_bytes) != submission["patch_digest"]:
        raise CandidateRunnerError("runner patch bytes changed")
    return job, submission, root, patch


def _public_result(
    job: dict[str, Any], agent_label: str, model_label: str, result: dict[str, Any]
) -> dict[str, Any]:
    measurement = result.get("measurement")
    measurement_summary = None
    if isinstance(measurement, dict):
        measurement_summary = {
            key: measurement.get(key)
            for key in (
                "metric", "unit", "baseline_median", "candidate_median",
                "baseline_relative_mad", "candidate_relative_mad", "stable", "speedup",
                "cross_block_agreement",
                "baseline_samples", "candidate_samples", "cross_block_detail",
                # Paired campaigns (internal issue #191): per-operation samples and
                # ratios the hosted validator recomputes against its floors.
                "operation_detail",
            )
            if key in measurement
        }
    activation_decision_digest = None
    for gate in result.get("gates", []):
        if gate.get("name") == "activation-authorization":
            activation_decision_digest = gate.get("decision_digest")
    return {
        "schema_version": 1,
        "truth_label": "EVALUATOR_OWNED_RESEARCH_RESULT",
        "job_id": job["job_id"],
        "submission_id": job["submission_id"],
        "campaign_id": result["campaign_id"],
        "campaign_digest": result["campaign_digest"],
        "patch_digest": result["patch_digest"],
        "status": result["status"],
        "reason_code": result["reason_code"],
        "result_record_digest": result["record_digest"],
        "changed_paths": result["changed_paths"],
        "agent": {
            "label": agent_label,
            "model": model_label,
            "authority": "SELF_REPORTED",
        },
        "measurement": measurement_summary,
        "gates": [
            {"name": gate.get("name"), "outcome": gate.get("outcome"),
             **({"block": gate.get("block"), "detail": gate.get("detail")}
                if gate.get("name") == "measurement-preflight" else {})}
            for gate in result.get("gates", [])
        ],
        "provenance": {
            "upstream_repository": result.get("provenance", {}).get("upstream_repository"),
            "upstream_commit": result.get("provenance", {}).get("upstream_commit"),
            "upstream_tree": result.get("provenance", {}).get("upstream_tree"),
            "runner_source_digest": result.get("runner", {}).get("digest"),
            "activation_decision_digest": activation_decision_digest,
        },
    }


def _events(
    job: dict[str, Any], result: dict[str, Any], public_metadata: dict[str, Any] | None
) -> list[dict[str, Any]]:
    terminal = result["status"]
    reason = result["reason_code"]
    states: list[tuple[str, str]]
    if terminal == "RESEARCH_CANDIDATE":
        states = [
            ("CHECKING", "BUILD_COMPLETE"),
            ("MEASURING", "CHECKS_COMPLETE"),
            (terminal, reason),
        ]
    elif terminal == "VALID_NOT_FASTER":
        states = [
            ("CHECKING", "BUILD_COMPLETE"),
            ("MEASURING", "CHECKS_COMPLETE"),
            (terminal, reason),
        ]
    elif terminal == "REJECTED" and reason not in EARLY_REJECTION_REASONS:
        states = [("CHECKING", "BUILD_COMPLETE"), (terminal, reason)]
    else:
        states = [(terminal, reason)]
    return [
        {
            "new_state": state,
            "reason_code": state_reason,
            "input_digest": _input_digest(job, result, state),
            "result": public_metadata if state in {"RESEARCH_CANDIDATE", "VALID_NOT_FASTER"} else None,
        }
        for state, state_reason in states
    ]


def run_request(
    request: Any,
    *,
    cwd: Path,
    lab_root: Path = DEFAULT_LAB_ROOT,
    campaign_path: Path = DEFAULT_CAMPAIGN_PATH,
    source_path: Path = DEFAULT_SOURCE_PATH,
    activation_public_key_path: Path = DEFAULT_ACTIVATION_PUBLIC_KEY_PATH,
    containment_workspace: Path = DEFAULT_CONTAINMENT_WORKSPACE,
    build_workspace_root: Path = DEFAULT_BUILD_WORKSPACE_ROOT,
    toolchain_home: Path = DEFAULT_TOOLCHAIN_HOME,
    execute: Callable[..., dict[str, Any]] = run_candidate,
) -> dict[str, Any]:
    job, submission, root, patch = _validate_private_input(request, cwd=cwd)
    campaign = validate_campaign(load_json(campaign_path))
    try:
        require_campaign_evidence_capacity(campaign)
    except ValueError as exc:
        raise CandidateRunnerError(str(exc)) from exc
    if (
        campaign["campaign_id"] != job["campaign_id"]
        or sha256_bytes(canonical_json_bytes(campaign)) != job["campaign_digest"]
    ):
        raise CandidateRunnerError("runner campaign identity changed")
    agent_label = submission["agent"] or "self-reported agent unavailable"
    if not isinstance(agent_label, str) or AGENT_MODEL_RE.fullmatch(agent_label) is None:
        agent_label = "self-reported agent unavailable"
    model = submission["model"] or "self-reported model unavailable"
    if not isinstance(model, str) or AGENT_MODEL_RE.fullmatch(model) is None:
        model = "self-reported model unavailable"
    identity_suffix = _sha256(job["submission_id"].encode("ascii"))[:24]
    lease_suffix = _sha256(canonical_json_bytes({
        "job_id": job["job_id"], "fence": job["fence"],
    }))[:24]
    agent_id = f"hosted-agent-{identity_suffix}"
    candidate_id = f"hosted-submission-{identity_suffix}"

    prior = {name: os.environ.get(name) for name in (
        "CARGO_HOME", "HOME", "PATH", "RUSTUP_HOME",
        "PVFAST_CAMPAIGN_ACTIVATION_PUBLIC_KEY_FILE",
        "PVFAST_ORACLE_CONTAINMENT", "PVFAST_ORACLE_CONTAINMENT_WORKSPACE",
    )}
    os.environ.update({
        "CARGO_HOME": str(toolchain_home / "cargo-home"),
        "HOME": str(toolchain_home),
        "PATH": f"{toolchain_home}/cargo-bin:/usr/local/bin:/usr/bin:/bin",
        "RUSTUP_HOME": str(toolchain_home / "rustup-home"),
        "PVFAST_CAMPAIGN_ACTIVATION_PUBLIC_KEY_FILE": str(activation_public_key_path),
        "PVFAST_ORACLE_CONTAINMENT": "cgroup-supervised",
        "PVFAST_ORACLE_CONTAINMENT_WORKSPACE": str(containment_workspace),
    })
    try:
        execute_kwargs: dict[str, Any] = {
            "campaign_path": campaign_path,
            "source": source_path,
            "patch_path": patch,
            "candidate_id": candidate_id,
            "agent_id": agent_id,
            "agent_model": model,
            "results_path": root / "results.jsonl",
            "artifacts_root": root / "candidate-evidence",
            "lab_root": lab_root,
        }
        if execute is run_candidate:
            workspace_path = build_workspace_root / f"attempt-{lease_suffix}"
            execute_kwargs["candidate_command_executor"] = CandidateCommandSandbox(
                unit_prefix=f"pvfast-candidate-{lease_suffix}",
                canonical_source=source_path,
                aggregate_root=build_workspace_root,
                evaluator_state=(
                    activation_public_key_path,
                    Path("/run/credentials"),
                    Path("/var/lib/provably-fast/dispatcher"),
                    Path("/var/lib/provably-fast/evidence"),
                    Path("/etc/provably-fast"),
                ),
            )
            execute_kwargs["candidate_workspace_path"] = workspace_path
            execute_kwargs["_hosted_identity_capability"] = _HOSTED_IDENTITY_CAPABILITY
        source_scope = (
            _private_source_clone(source_path, root, campaign)
            if execute is run_candidate else nullcontext(source_path)
        )
        with source_scope as candidate_source:
            execute_kwargs["source"] = candidate_source
            result = execute(**execute_kwargs)
    finally:
        for name, value in prior.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value
    result = validate_result(result)
    validate_measurement_claim(result, campaign)
    if (
        result.get("campaign_id") != job["campaign_id"]
        or result.get("campaign_digest") != job["campaign_digest"]
        or result.get("patch_digest") != submission["patch_digest"]
        or result.get("candidate_id") != candidate_id
        or result.get("agent_id") != agent_id
        or result.get("agent_model") != model
        or (result.get("changed_paths") != submission["changed_paths"]
            and not (result.get("status") in {"REJECTED", "INFRASTRUCTURE_FAILED"}
                     and result.get("changed_paths") == []))
        or result.get("evidence_class") != "MEASURED_ATTEMPT"
        or result.get("status") not in {
            "RESEARCH_CANDIDATE", "VALID_NOT_FASTER", "REJECTED", "INFRASTRUCTURE_FAILED"
        }
        or not SHA256_RE.fullmatch(str(result.get("record_digest", "")))
    ):
        raise CandidateRunnerError("candidate result identity is invalid")

    private_artifacts = _private_artifacts(root, result)
    public_metadata = None
    if result["status"] in {"RESEARCH_CANDIDATE", "VALID_NOT_FASTER"}:
        public = _public_result(job, agent_label, model, result)
        public_bytes = canonical_json_bytes(public)
        public_name = "public-result.json"
        public_path = root / public_name
        descriptor = os.open(
            public_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600
        )
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(public_bytes)
            handle.flush()
            os.fsync(handle.fileno())
        public_metadata = {
            "name": public_name,
            "media_type": "application/json",
            "byte_length": len(public_bytes),
            "digest": _sha256(public_bytes),
            "signature_reference": None,
            "storage_class": "PUBLIC_SANITIZED",
        }
    return {
        "schema_version": 1,
        "events": _events(job, result, public_metadata),
        "private_artifacts": private_artifacts,
    }


def _read_request() -> Any:
    data = sys.stdin.buffer.read(MAX_REQUEST_BYTES + 1)
    if not data or len(data) > MAX_REQUEST_BYTES:
        raise CandidateRunnerError("runner request size is invalid")
    try:
        return json.loads(data)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise CandidateRunnerError("runner request is invalid JSON") from exc


def main() -> int:
    try:
        response = run_request(_read_request(), cwd=Path.cwd())
    except (CandidateRunnerError, CampaignError, OSError, ValueError) as exc:
        print(f"candidate runner failed: {exc}", file=sys.stderr)
        return 2
    sys.stdout.buffer.write(canonical_json_bytes(response))
    return 0

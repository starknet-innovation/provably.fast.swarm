"""Internal issue #107: the no-model rehearsal of the communication-value experiment.

Runs the preregistered arms end to end through the REAL coordinator with
deterministic fixture adapters (no model, no dispatch, no network) and
verifies the mechanics the experiment depends on:

* the manifest validates and pins matched budgets for all three arms;
* each arm completes a full coordinator round with raw evidence retained
  (attempts, artifacts, receipts);
* a no-host fixture determinism check passes: identical fixture rounds produce
  identical decisions and evidence shapes;
* the stopping rule holds: a failing adapter leaves the prior graph and
  results untouched and the failure stays visible as retained evidence;
* the execution ledger reconstructs completed roles, evaluator attempts,
  fixture tokens, supervised CPU, and wall time from retained evidence; missing
  work cannot receive planned-round credit.

What the rehearsal deliberately does NOT prove: the quiet-host A/A gate or the arms' differential
treatment (shared-evidence accumulation versus isolated sequential search
across rounds) needs multi-round/multi-work coordination, which the
single-round coordinator does not implement yet (owned by internal #106/Codex).
Both arms here run the only expressible unit (one real coordinator round
each) so that everything except that treatment is verified rails. A null
result is a successful experiment; a rehearsal is not a result at all.
"""
from __future__ import annotations

import copy
import datetime as dt
import hashlib
import json
import os
import stat
import subprocess
import uuid
from pathlib import Path, PurePosixPath
from typing import Any, Callable

from .coordination import (
    AdapterEvidenceError,
    AdapterResult,
    SupervisorStatus,
    admit_human_seed,
    run_coordinator,
)
from .core import (
    CampaignError,
    InfrastructureError,
    append_result,
    load_json,
    result_digest,
    sha256_file,
    source_file_set_identity,
    validate_result,
)
from .experiment_manifest import (
    ARM_GRAPH_COORDINATION,
    ARM_INDEPENDENT_GROUP,
    ARM_SEQUENTIAL_CONTROL,
    EXPERIMENT_IMPLEMENTATION_FILES,
    build_experiment_manifest,
    manifest_digest,
)
from .research_context import canonical_json_bytes
from .research_graph import campaign_digest
from .supervision import FIXED_ENVIRONMENT, supervisor_profile_digest

REHEARSAL_SCHEMA = "provably.fast/experiment-rehearsal/v1"
REHEARSAL_TRUTH_LABEL = "REHEARSAL_NOT_AN_EXPERIMENT_RESULT"

FIXTURE_TOKENS_PER_ROLE = 1_000
ROLES_PER_ROUND = 3

AGENT_RESPONSE_SCHEMA = "provably-fast.agent-response.v1"
STOPPING_PROBE_MESSAGE = "rehearsal stopping-rule probe: synthetic cleanup uncertainty"
PREREGISTERED_MANIFEST_NAME = "preregistered-manifest.json"


def _utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z")


class _EvidenceRootGuard:
    """Live descriptor capability for the evaluator-selected evidence root."""

    def __init__(self, root: Path, descriptor: int) -> None:
        self.root = root
        self.descriptor = descriptor
        self._children: list[_EvidenceChildGuard] = []
        metadata = os.fstat(descriptor)
        self.identity = (metadata.st_dev, metadata.st_ino)

    def assert_current(self, operation: str) -> None:
        """Reject path substitution immediately before a descendant operation."""
        candidate = -1
        try:
            candidate = os.open(
                self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
            )
            metadata = os.fstat(candidate)
            if (metadata.st_dev, metadata.st_ino) != self.identity:
                raise InfrastructureError(
                    f"evidence root changed before {operation}"
                )
        except OSError as exc:
            raise InfrastructureError(
                f"evidence root unavailable before {operation}"
            ) from exc
        finally:
            if candidate >= 0:
                os.close(candidate)

    def create_child(self, name: str, operation: str) -> _EvidenceChildGuard:
        """Create and pin one direct evidence subtree without following links."""
        if not name or name in {".", ".."} or "/" in name or "\0" in name:
            raise InfrastructureError("invalid evidence child name")
        self.assert_current(operation)
        os.mkdir(name, 0o700, dir_fd=self.descriptor)
        descriptor = -1
        try:
            descriptor = os.open(
                name,
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                dir_fd=self.descriptor,
            )
            os.fsync(descriptor)
            os.fsync(self.descriptor)
            child = _EvidenceChildGuard(self, name, descriptor)
            self._children.append(child)
            return child
        except Exception:
            if descriptor >= 0:
                os.close(descriptor)
            try:
                os.rmdir(name, dir_fd=self.descriptor)
                os.fsync(self.descriptor)
            except OSError:
                pass
            raise

    def close(self) -> None:
        for child in reversed(self._children):
            child.close()
        self._children.clear()
        if self.descriptor >= 0:
            os.close(self.descriptor)
            self.descriptor = -1


class _EvidenceChildGuard:
    """Pinned direct child of an evidence-root capability."""

    def __init__(
        self, parent: _EvidenceRootGuard, name: str, descriptor: int
    ) -> None:
        self.parent = parent
        self.name = name
        self.root = parent.root / name
        self.descriptor = descriptor
        metadata = os.fstat(descriptor)
        self.identity = (metadata.st_dev, metadata.st_ino)

    def assert_current(self, operation: str) -> None:
        self.parent.assert_current(operation)
        candidate = -1
        try:
            candidate = os.open(
                self.name,
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                dir_fd=self.parent.descriptor,
            )
            metadata = os.fstat(candidate)
            if (metadata.st_dev, metadata.st_ino) != self.identity:
                raise InfrastructureError(
                    f"evidence subtree changed before {operation}"
                )
        except OSError as exc:
            raise InfrastructureError(
                f"evidence subtree unavailable before {operation}"
            ) from exc
        finally:
            if candidate >= 0:
                os.close(candidate)

    def close(self) -> None:
        if self.descriptor >= 0:
            os.close(self.descriptor)
            self.descriptor = -1


_EvidenceGuard = _EvidenceRootGuard | _EvidenceChildGuard
MAX_REHEARSAL_FILE_BYTES = 16 * 1024 * 1024
MAX_REHEARSAL_TREE_ENTRIES = 10_000


def _guarded_parts(relative: str) -> tuple[str, ...]:
    path = PurePosixPath(relative)
    parts = path.parts
    if path.is_absolute() or not parts or any(
        part in {"", ".", ".."} for part in parts
    ):
        raise InfrastructureError("invalid retained evidence path")
    return parts


def _open_guarded_parent(
    guard: _EvidenceGuard, relative: str, operation: str
) -> tuple[int, str]:
    """Open a descendant parent from the retained directory capability."""
    guard.assert_current(operation)
    parts = _guarded_parts(relative)
    descriptor = os.dup(guard.descriptor)
    try:
        for part in parts[:-1]:
            child = os.open(
                part,
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                dir_fd=descriptor,
            )
            os.close(descriptor)
            descriptor = child
        return descriptor, parts[-1]
    except OSError as exc:
        os.close(descriptor)
        raise InfrastructureError(
            f"retained evidence unavailable during {operation}"
        ) from exc


def _read_guarded_file(
    guard: _EvidenceGuard,
    relative: str,
    *,
    operation: str,
    missing_ok: bool = False,
) -> bytes | None:
    """Read bounded bytes through the pinned subtree, never its pathname."""
    parent = -1
    descriptor = -1
    try:
        parent, name = _open_guarded_parent(guard, relative, operation)
        try:
            descriptor = os.open(
                name,
                os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                dir_fd=parent,
            )
        except FileNotFoundError:
            if missing_ok:
                return None
            raise
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise InfrastructureError("retained evidence is not a regular file")
        if before.st_size > MAX_REHEARSAL_FILE_BYTES:
            raise InfrastructureError("retained evidence exceeds rehearsal byte bound")
        chunks: list[bytes] = []
        remaining = before.st_size
        while remaining:
            chunk = os.read(descriptor, min(remaining, 1024 * 1024))
            if not chunk:
                raise InfrastructureError("retained evidence changed during inspection")
            remaining -= len(chunk)
            chunks.append(chunk)
        after = os.fstat(descriptor)
        if os.read(descriptor, 1) or (
            before.st_dev,
            before.st_ino,
            before.st_size,
            before.st_mtime_ns,
            before.st_ctime_ns,
        ) != (
            after.st_dev,
            after.st_ino,
            after.st_size,
            after.st_mtime_ns,
            after.st_ctime_ns,
        ):
            raise InfrastructureError("retained evidence changed during inspection")
        return b"".join(chunks)
    except InfrastructureError:
        raise
    except OSError as exc:
        raise InfrastructureError(
            f"retained evidence unavailable during {operation}"
        ) from exc
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        if parent >= 0:
            os.close(parent)


def _guarded_regular_descendants(
    guard: _EvidenceGuard, relative: str, *, operation: str
) -> list[str]:
    """List a bounded regular-file tree through no-follow descriptors."""
    parent = -1
    root = -1
    observed: list[str] = []
    visited = 0
    try:
        parent, name = _open_guarded_parent(guard, relative, operation)
        root = os.open(
            name,
            os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
            dir_fd=parent,
        )

        def walk(descriptor: int, prefix: PurePosixPath, depth: int) -> None:
            nonlocal visited
            if depth > 32:
                raise InfrastructureError("retained evidence tree exceeds depth bound")
            for entry in sorted(os.listdir(descriptor)):
                visited += 1
                if visited > MAX_REHEARSAL_TREE_ENTRIES:
                    raise InfrastructureError("retained evidence tree exceeds entry bound")
                metadata = os.stat(entry, dir_fd=descriptor, follow_symlinks=False)
                path = prefix / entry
                if stat.S_ISDIR(metadata.st_mode):
                    child = os.open(
                        entry,
                        os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                        dir_fd=descriptor,
                    )
                    try:
                        opened = os.fstat(child)
                        if (opened.st_dev, opened.st_ino) != (
                            metadata.st_dev,
                            metadata.st_ino,
                        ):
                            raise InfrastructureError(
                                "retained evidence changed during traversal"
                            )
                        walk(child, path, depth + 1)
                    finally:
                        os.close(child)
                elif stat.S_ISREG(metadata.st_mode):
                    child = os.open(
                        entry, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                        dir_fd=descriptor,
                    )
                    try:
                        opened = os.fstat(child)
                        if not stat.S_ISREG(opened.st_mode) or (
                            opened.st_dev,
                            opened.st_ino,
                        ) != (metadata.st_dev, metadata.st_ino):
                            raise InfrastructureError(
                                "retained evidence changed during traversal"
                            )
                    finally:
                        os.close(child)
                    observed.append(path.as_posix())
                else:
                    raise InfrastructureError(
                        "retained evidence tree contains a non-regular entry"
                    )

        walk(root, PurePosixPath(), 0)
        return observed
    except InfrastructureError:
        raise
    except OSError as exc:
        raise InfrastructureError(
            f"retained evidence unavailable during {operation}"
        ) from exc
    finally:
        if root >= 0:
            os.close(root)
        if parent >= 0:
            os.close(parent)


def _load_guarded_results(guard: _EvidenceGuard) -> list[dict[str, Any]]:
    raw = _read_guarded_file(
        guard,
        "results.jsonl",
        operation="experiment result inspection",
        missing_ok=True,
    )
    if raw is None:
        return []
    results: list[dict[str, Any]] = []
    attempt_ids: set[str] = set()
    try:
        lines = raw.decode("utf-8").splitlines()
    except UnicodeDecodeError as exc:
        raise InfrastructureError("retained rehearsal results are not UTF-8") from exc
    for line_number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            result = validate_result(json.loads(line))
            if result["attempt_id"] in attempt_ids:
                raise CampaignError(f"duplicate attempt_id: {result['attempt_id']}")
            attempt_ids.add(result["attempt_id"])
            results.append(result)
        except (CampaignError, json.JSONDecodeError) as exc:
            raise InfrastructureError(
                f"invalid retained rehearsal result at line {line_number}"
            ) from exc
    return results


def _prepare_evidence_root(root: Path) -> _EvidenceRootGuard:
    """Create, identity-pin and persist the evaluator-selected evidence root.

    Invariant: the root is a real directory whose opened identity is carried
    into preregistration; every directory entry created here is durable before
    any round; and later writes must reject a renamed or substituted root.
    Platform aliases above the selected root remain permitted.
    """
    missing: list[Path] = []
    cursor = root
    while not cursor.exists():
        missing.append(cursor)
        if cursor == cursor.parent:
            break
        cursor = cursor.parent

    root.mkdir(parents=True, exist_ok=True)

    root_metadata = os.lstat(root)
    root_descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    opened_root = os.fstat(root_descriptor)
    if (opened_root.st_dev, opened_root.st_ino) != (
        root_metadata.st_dev,
        root_metadata.st_ino,
    ):
        os.close(root_descriptor)
        raise InfrastructureError("evidence root changed while it was opened")

    # The caller may have just created ``root`` (the default CLI uses
    # mkdtemp), so always persist its entry as well as entries created here.
    try:
        parents = {root.parent, *(path.parent for path in missing)}
        for parent in sorted(parents, key=lambda path: len(path.parts), reverse=True):
            descriptor = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
        os.fsync(root_descriptor)
        return _EvidenceRootGuard(root, root_descriptor)
    except Exception:
        os.close(root_descriptor)
        raise


def _retain_preregistered_manifest(
    guard: _EvidenceRootGuard, manifest: dict[str, Any]
) -> dict[str, Any]:
    """Retain protocol bytes in the identity-pinned root before any round."""
    payload = canonical_json_bytes(manifest)
    digest = manifest_digest(manifest)
    manifest_descriptor = -1
    created = False
    try:
        guard.assert_current("preregistration")
        manifest_descriptor = os.open(
            PREREGISTERED_MANIFEST_NAME,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o600,
            dir_fd=guard.descriptor,
        )
        created = True
        offset = 0
        while offset < len(payload):
            written = os.write(manifest_descriptor, payload[offset:])
            if written <= 0:
                raise OSError("manifest write made no progress")
            offset += written
        os.fsync(manifest_descriptor)
        os.fchmod(manifest_descriptor, 0o444)
        os.fsync(manifest_descriptor)
        os.fsync(guard.descriptor)
    except Exception:
        if created and guard.descriptor >= 0:
            try:
                os.unlink(PREREGISTERED_MANIFEST_NAME, dir_fd=guard.descriptor)
                os.fsync(guard.descriptor)
            except OSError:
                pass
        raise
    finally:
        if manifest_descriptor >= 0:
            os.close(manifest_descriptor)
    return {
        "path": PREREGISTERED_MANIFEST_NAME,
        "sha256": digest,
        "bytes": len(payload),
    }


def fixture_supervisor_profile(*, wall_seconds: int, max_output_bytes: int) -> dict[str, Any]:
    """The validated supervisor profile shape with fixture identities.

    The profile passes ``validate_supervisor_profile`` unchanged; only the
    launcher identity and policies are fixture values, so the rehearsal
    exercises the real plan/supervisor validation path.
    """
    del max_output_bytes  # the plan budget carries it; the profile does not
    return {
        "schema_version": 1,
        "profile_id": "linux-systemd-cgroup-v2-owner-operated-v1",
        "kind": "LINUX_SYSTEMD_CGROUP_V2",
        "truth_label": "OWNER_OPERATED_RESOURCE_CONTAINMENT",
        "runtime_user": "nobody",
        "runtime_group": "nogroup",
        "wall_seconds": wall_seconds,
        "aggregate_cpu_seconds": 1200,
        "memory_bytes": 4 * 1024**3,
        "swap_bytes": 0,
        "pids_max": 256,
        "workspace_bytes": 8 * 1024**3,
        "workspace_inodes": 500_000,
        "stdout_bytes": 50_000,
        "stderr_bytes": 50_000,
        "environment_allowlist": [],
        "network_policy": "EGRESS_ALLOWED_AGENT_API",
        "teardown_policy": "SYSTEMD_CGROUP_KILL_AND_ABSENCE_VERIFY",
        "terminal_hold_seconds": 5,
        "launcher_identity": {
            "identity_type": "SYSTEMD_TOOL_SET_SHA256",
            "systemd_run": {
                "path": "/usr/bin/systemd-run",
                "resolved_path": "/usr/bin/systemd-run",
                "sha256": "1" * 64,
            },
            "systemctl": {
                "path": "/usr/bin/systemctl",
                "resolved_path": "/usr/bin/systemctl",
                "sha256": "2" * 64,
            },
            "terminal_hold": {
                "path": "/usr/bin/sleep",
                "resolved_path": "/usr/bin/sleep",
                "sha256": "3" * 64,
            },
        },
    }


def _supervisor_evidence(
    profile: dict[str, Any], *, status: SupervisorStatus = SupervisorStatus.COMPLETED
) -> dict[str, Any]:
    completed = status == SupervisorStatus.COMPLETED
    return {
        "schema_version": 1,
        "profile_id": profile["profile_id"],
        "profile_digest": supervisor_profile_digest(profile),
        "kind": profile["kind"],
        "truth_label": profile["truth_label"],
        "network_policy": profile["network_policy"],
        "teardown_policy": profile["teardown_policy"],
        "environment_names": sorted(set(FIXED_ENVIRONMENT) | set(profile["environment_allowlist"])),
        "supported": True,
        "cleanup_verified": True,
        "tools": copy.deepcopy(profile["launcher_identity"]),
        "workspace": {"mount_type": "fixture"},
        "cgroup": {"cpu_usage_usec": 1000} if completed else None,
        "terminal": {"Result": "success"} if completed else None,
        "accounting_started": completed,
        "diagnostic": None,
    }


def _proposal(title: str) -> dict[str, Any]:
    return {
        "schema_version": AGENT_RESPONSE_SCHEMA,
        "title": title,
        "summary": "Deterministic rehearsal proposal; no model was consulted.",
        "hypothesis": "Fixture hypothesis for rehearsal mechanics only.",
        "mechanism": "Fixture mechanism for rehearsal mechanics only.",
        "expected_effect": "None; this is not research evidence.",
        "test_plan": "Fixture plan; the real evaluator is not exercised.",
    }


def _fixture_adapter(**kwargs: object) -> AdapterResult:
    """Deterministic no-model adapter; writes to the worktree like a real one."""
    from .coordination import _retain_adapter_artifact

    role = kwargs["role"]
    worktree = kwargs["worktree"]
    artifact_dir = kwargs["artifact_dir"]
    artifacts_root = kwargs["artifacts_root"]
    assert isinstance(role, dict) and isinstance(worktree, Path)
    assert isinstance(artifact_dir, Path) and isinstance(artifacts_root, Path)
    target = worktree / "crates/stwo/src/prover/backend/simd/fft/ifft.rs"
    if target.exists():
        with target.open("a", encoding="utf-8") as handle:
            handle.write(f"// rehearsal {role['role']}\n")
    retained = tuple(
        _retain_adapter_artifact(
            artifact_dir / name, data, artifacts_root=artifacts_root, kind=kind
        )
        for kind, name, data in (
            ("agent-prompt", "prompt.json", b"rehearsal prompt"),
            ("agent-stdout", "stdout.jsonl", b"rehearsal stdout"),
            ("agent-stderr", "stderr.log", b"rehearsal stderr"),
        )
    )
    return AdapterResult(
        proposal=_proposal(role["role"].replace("_", " ").title()),
        executable={"name": "rehearsal-fixture", "sha256": "0" * 64},
        output_digest=hashlib.sha256(b"rehearsal stdout").hexdigest(),
        event_count=1,
        duration_seconds=0.01,
        artifacts=retained,
        process_status=SupervisorStatus.COMPLETED,
        supervisor=_supervisor_evidence(kwargs["supervisor_profile"]),
        model_tokens=FIXTURE_TOKENS_PER_ROLE,
    )


def _failing_adapter(**kwargs: object) -> AdapterResult:
    from .coordination import _retain_adapter_artifact

    artifact_dir = kwargs["artifact_dir"]
    artifacts_root = kwargs["artifacts_root"]
    assert isinstance(artifact_dir, Path) and isinstance(artifacts_root, Path)
    retained_artifact = _retain_adapter_artifact(
        artifact_dir / "failure.json",
        canonical_json_bytes({
            "reason_code": "SUPERVISOR_CLEANUP_FAILED",
            "detail": STOPPING_PROBE_MESSAGE,
        }),
        artifacts_root=artifacts_root,
        kind="agent-failure",
    )
    retained = AdapterResult(
        proposal=None,
        executable={"name": "rehearsal-fixture", "sha256": "0" * 64},
        output_digest=hashlib.sha256(b"").hexdigest(),
        event_count=0,
        duration_seconds=0.01,
        process_status=SupervisorStatus.CLEANUP_FAILED,
        returncode=125,
        supervisor=_supervisor_evidence(
            kwargs["supervisor_profile"], status=SupervisorStatus.CLEANUP_FAILED
        ),
        artifacts=(retained_artifact,),
        model_tokens=0,
    )
    raise AdapterEvidenceError(
        STOPPING_PROBE_MESSAGE,
        retained,
        fatal=True,
    )


def _fixture_evaluator(template: dict[str, Any], campaign: dict[str, Any]) -> Callable[..., dict[str, Any]]:
    """Deterministic evaluator over the retained demo attempt shape."""

    def evaluate(**kwargs: object) -> dict[str, Any]:
        result = copy.deepcopy(template)
        result["attempt_id"] = str(uuid.uuid4())
        result["created_at"] = _utc_now()
        result["campaign_id"] = campaign["campaign_id"]
        result["campaign_digest"] = campaign_digest(campaign)
        result["candidate_id"] = str(kwargs["candidate_id"])
        result["agent_id"] = str(kwargs["agent_id"])
        result["agent_model"] = str(kwargs["agent_model"])
        result["patch_digest"] = hashlib.sha256(
            Path(kwargs["patch_path"]).read_bytes()
        ).hexdigest()
        result["record_digest"] = result_digest(result)
        append_result(Path(kwargs["results_path"]), result)
        return result

    return evaluate


def _write_fixture_source(
    root: Path, *, root_guard: _EvidenceGuard
) -> tuple[dict[str, Any], Path, Path]:
    """A mock upstream exactly like the coordination fixtures use."""
    root_guard.assert_current("fixture source creation")
    source = root / "source"
    source.mkdir(parents=True)
    # Pinned dates: the fixture commit hash, and therefore the campaign
    # digest and manifest digest, are deterministic across rehearsal runs.
    fixture_env = {
        "GIT_AUTHOR_DATE": "2000-01-01T00:00:00Z",
        "GIT_COMMITTER_DATE": "2000-01-01T00:00:00Z",
    }
    def git(*arguments: str) -> None:
        root_guard.assert_current("fixture Git operation")
        subprocess.run(["git", *arguments], cwd=source, check=True,
                       env={**dict(__import__("os").environ), **fixture_env})
    git("init", "-q")
    git("config", "user.email", "rehearsal@example.com")
    git("config", "user.name", "Rehearsal")
    target = source / "crates/stwo/src/prover/backend/simd/fft"
    root_guard.assert_current("fixture source write")
    target.mkdir(parents=True)
    (target / "ifft.rs").write_text("pub fn rehearsal() -> u32 { 1 }\n", encoding="utf-8")
    (target / "rfft.rs").write_text("pub fn rehearsal_r() -> u32 { 1 }\n", encoding="utf-8")
    git("add", ".")
    git("commit", "-qm", "rehearsal fixture")
    subprocess.run(
        ["git", "remote", "add", "origin", "https://github.com/example/proving.git"],
        cwd=source, check=True,
    )
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=source, text=True).strip()
    tree = subprocess.check_output(["git", "rev-parse", "HEAD^{tree}"], cwd=source, text=True).strip()
    campaign = load_json(Path(__file__).resolve().parents[1] / "campaigns/stwo-simd-kernel-v1/campaign.json")
    campaign["campaign_id"] = "rehearsal-communication-value-v1"
    campaign["upstream"] = {
        "repository": "https://github.com/example/proving.git",
        "commit": commit,
        "tree": tree,
        "toolchain": campaign["upstream"]["toolchain"],
    }
    campaign_path = root / "campaign.json"
    root_guard.assert_current("fixture campaign write")
    campaign_path.write_bytes(canonical_json_bytes(campaign))
    return campaign, campaign_path, source


def _plan(campaign: dict[str, Any], *, research_mode: str, seed_record_id: str | None,
          profile: dict[str, Any]) -> dict[str, Any]:
    def role(actor: str, role_name: str, island: str) -> dict[str, Any]:
        return {
            "actor_id": actor,
            "role": role_name,
            "model": "rehearsal fixture model 1",
            "island_id": island,
            "adapter": {"kind": "GENERIC_JSONL", "command": ["printf"]},
        }

    seeded = research_mode == "HUMAN_SEEDED"
    return {
        "schema_version": 3,
        "truth_label": "RESEARCH_ONLY_NOT_PROMOTED",
        "campaign_id": campaign["campaign_id"],
        "campaign_digest": campaign_digest(campaign),
        "research_mode": research_mode,
        "seed_record_id": seed_record_id,
        "roles": [
            role(
                "rehearsal-seeded" if seeded else "rehearsal-open",
                "SEEDED_EXPLORER" if seeded else "OPEN_EXPLORER",
                "island-seeded" if seeded else "island-open",
            ),
            role("rehearsal-falsifier", "ADVERSARIAL_FALSIFIER", "island-falsifier"),
            role("rehearsal-blind", "BLIND_EXPLORER", "island-blind"),
        ],
        "reproducer": {"actor_id": "rehearsal-reproducer", "model": "deterministic evaluator"},
        "synthesizer": {"actor_id": "rehearsal-synthesizer", "model": "deterministic coordinator"},
        "budget": {
            "attempts_per_role": 1,
            "wall_seconds_per_role": 600,
            "max_output_bytes": 100000,
            "publication_slots_per_role": 1,
        },
        "supervisor": profile,
    }


def _prepare_round_state(root: Path, *, root_guard: _EvidenceGuard) -> None:
    """Empty retained state exactly as an open-ended launch requires."""
    root_guard.assert_current("round-state preparation")
    (root / "artifacts").mkdir(exist_ok=True)
    graph = root / "research-graph.jsonl"
    if not graph.exists():
        root_guard.assert_current("round graph initialization")
        graph.write_bytes(b"")


def _run_round(
    *,
    campaign_path: Path,
    source: Path,
    root: Path,
    plan: dict[str, Any],
    lab_root: Path,
    evaluator: Callable[..., dict[str, Any]],
    root_guard: _EvidenceGuard,
    adapter: Callable[..., AdapterResult] = _fixture_adapter,
    work_id: str,
) -> dict[str, Any]:
    root_guard.assert_current("round plan write")
    plan_path = root / "plan.json"
    plan_path.write_bytes(canonical_json_bytes(plan))
    run_id = hashlib.sha256(f"rehearsal-run:{work_id}".encode("ascii")).hexdigest()

    def verify_fixture_work(candidate_run_id: str, candidate_work_id: str) -> bool:
        return candidate_run_id == run_id and candidate_work_id == work_id

    root_guard.assert_current("coordinator execution")
    receipt = run_coordinator(
        campaign_path=campaign_path,
        plan_path=plan_path,
        source=source,
        results_path=root / "results.jsonl",
        artifacts_root=root / "artifacts",
        graph_path=root / "research-graph.jsonl",
        workspace_root=root / "workspaces",
        lab_root=lab_root,
        run_id=run_id,
        work_id=work_id,
        work_identity_verifier=verify_fixture_work,
        adapter_runner=adapter,
        evaluator=evaluator,
        path_guard=root_guard.assert_current,
    )
    root_guard.assert_current("coordinator evidence acceptance")
    return receipt


def _executed_round_ledger(
    receipt: dict[str, Any], results: list[dict[str, Any]]
) -> dict[str, Any]:
    """Derive rehearsal consumption from retained executions, never the plan."""
    adapter_runs = receipt.get("adapter_runs")
    role_outcomes = receipt.get("role_outcomes")
    if not isinstance(adapter_runs, list) or not isinstance(role_outcomes, list):
        raise InfrastructureError("rehearsal receipt omitted execution evidence")

    run_actor_ids = [run.get("actor_id") for run in adapter_runs]
    outcome_actor_ids = [outcome.get("actor_id") for outcome in role_outcomes]
    run_attempt_ids = [run.get("attempt_id") for run in adapter_runs]
    outcome_attempt_ids = [outcome.get("attempt_id") for outcome in role_outcomes]
    result_attempt_ids = [result.get("attempt_id") for result in results]
    execution_complete = (
        len(adapter_runs) == ROLES_PER_ROUND
        and len(role_outcomes) == ROLES_PER_ROUND
        and len(set(run_actor_ids)) == ROLES_PER_ROUND
        and set(run_actor_ids) == set(outcome_actor_ids)
        and all(run.get("process_status") == "COMPLETED" for run in adapter_runs)
        and all(
            outcome.get("coordination_state") == "EVALUATED"
            for outcome in role_outcomes
        )
        and None not in run_attempt_ids
        and None not in outcome_attempt_ids
        and len(set(run_attempt_ids)) == ROLES_PER_ROUND
        and set(run_attempt_ids) == set(outcome_attempt_ids)
        and set(run_attempt_ids) == set(result_attempt_ids)
    )

    supervised_cpu_seconds = 0.0
    adapter_wall_seconds = 0.0
    model_tokens = 0
    for run in adapter_runs:
        duration = run.get("duration_seconds")
        supervisor = run.get("supervisor")
        cgroup = supervisor.get("cgroup") if isinstance(supervisor, dict) else None
        cpu_usec = cgroup.get("cpu_usage_usec") if isinstance(cgroup, dict) else None
        run_tokens = run.get("model_tokens")
        if not isinstance(duration, (int, float)) or duration < 0:
            raise InfrastructureError("rehearsal receipt has invalid wall accounting")
        if not isinstance(cpu_usec, int) or cpu_usec < 0:
            raise InfrastructureError("rehearsal receipt has invalid CPU accounting")
        if type(run_tokens) is not int or not 0 <= run_tokens <= 1_000_000_000:
            raise InfrastructureError("rehearsal receipt has invalid model-token accounting")
        adapter_wall_seconds += float(duration)
        supervised_cpu_seconds += cpu_usec / 1_000_000
        model_tokens += run_tokens

    return {
        "execution_complete": execution_complete,
        "model_tokens": model_tokens,
        "evaluation_attempts": len(results),
        # The fixture evaluator performs no compilation. Agent-process CPU is
        # retained separately so it is not mislabeled as evaluator build CPU.
        "cpu_build_seconds": 0.0,
        "wall_seconds": adapter_wall_seconds,
        "supervised_agent_cpu_seconds": supervised_cpu_seconds,
    }


def _matched_budget_gate(
    arms: list[dict[str, Any]], manifest: dict[str, Any], repetitions: int
) -> bool:
    declared_by_arm = {
        arm["arm_id"]: arm["budget"] for arm in manifest["arms"]
    }
    rounds_by_arm = {arm["arm_id"]: arm["rounds"] for arm in arms}
    if set(rounds_by_arm) != set(declared_by_arm):
        return False
    if any(len(rounds) != repetitions for rounds in rounds_by_arm.values()):
        return False
    for block in manifest["allocation"]["blocks"]:
        for execution_position, arm_id in enumerate(block["arm_order"], start=1):
            matches = [
                round_ for round_ in rounds_by_arm[arm_id]
                if round_.get("block_id") == block["block_id"]
            ]
            if len(matches) != 1:
                return False
            round_ = matches[0]
            if (
                round_.get("execution_position") != execution_position
                or not round_["usage"]["execution_complete"]
            ):
                return False
            usage = round_["usage"]
            declared = declared_by_arm[arm_id]
            if (
                usage["model_tokens"] != declared["model_tokens"]
                or usage["evaluation_attempts"] != declared["evaluation_attempts"]
                or usage["cpu_build_seconds"] > declared["cpu_build_seconds"]
                or usage["wall_seconds"] > declared["wall_seconds"]
            ):
                return False
    if len(manifest["allocation"]["blocks"]) != repetitions:
        return False
    return True


def _fixture_receipt_evidence_shape(receipt: dict[str, Any]) -> dict[str, Any]:
    """Project stable fixture evidence while excluding random object identities."""
    role_outcomes = [
        {
            "actor_id": outcome.get("actor_id"),
            "role": outcome.get("role"),
            "lead_id_present": outcome.get("lead_id") is not None,
            "attempt_id_present": outcome.get("attempt_id") is not None,
            "coordination_state": outcome.get("coordination_state"),
            "evaluator_status": outcome.get("evaluator_status"),
            "reason": outcome.get("reason"),
        }
        for outcome in receipt.get("role_outcomes", [])
    ]
    adapter_runs = []
    for run in receipt.get("adapter_runs", []):
        artifacts = run.get("artifacts", [])
        adapter_runs.append({
            "actor_id": run.get("actor_id"),
            "role": run.get("role"),
            "adapter_kind": run.get("adapter_kind"),
            "process_status": run.get("process_status"),
            "returncode": run.get("returncode"),
            "event_count": run.get("event_count"),
            "model_tokens": run.get("model_tokens"),
            "duration_seconds": run.get("duration_seconds"),
            "attempt_id_present": run.get("attempt_id") is not None,
            "patch_digest_present": run.get("patch_digest") is not None,
            "lead_id_present": run.get("lead_id") is not None,
            "artifact_inventory": [
                {
                    "kind": artifact.get("kind"),
                    "sha256": artifact.get("sha256"),
                }
                for artifact in artifacts
                if isinstance(artifact, dict)
            ],
            "executable": run.get("executable"),
            "executed_argv": run.get("executed_argv"),
            "campaign_identity": run.get("campaign_identity"),
            "edit_policy_identity": run.get("edit_policy_identity"),
            "runner_identity": run.get("runner_identity"),
            "supervisor": run.get("supervisor"),
        })
    receipt_artifact = receipt.get("receipt_artifact")
    return {
        "schema_version": receipt.get("schema_version"),
        "truth_label": receipt.get("truth_label"),
        "research_mode": receipt.get("research_mode"),
        "blindness_boundary": receipt.get("blindness_boundary"),
        "strong_filesystem_blindness": receipt.get("strong_filesystem_blindness"),
        "reproduction_failure": receipt.get("reproduction_failure"),
        "decision": receipt.get("decision"),
        "role_outcomes": role_outcomes,
        "adapter_runs": adapter_runs,
        "receipt_artifact_kind": (
            receipt_artifact.get("kind")
            if isinstance(receipt_artifact, dict)
            else None
        ),
    }


def run_no_model_rehearsal(*, root: Path, lab_root: Path, repetitions: int = 1,
                            as_of: str | None = None) -> dict[str, Any]:
    """Drive all three arms through the real coordinator with fixture adapters."""
    root_guard = _prepare_evidence_root(root)
    try:
        return _run_no_model_rehearsal_guarded(
            root=root,
            lab_root=lab_root,
            repetitions=repetitions,
            as_of=as_of,
            root_guard=root_guard,
        )
    finally:
        root_guard.close()


def _run_no_model_rehearsal_guarded(
    *,
    root: Path,
    lab_root: Path,
    repetitions: int,
    as_of: str | None,
    root_guard: _EvidenceRootGuard,
) -> dict[str, Any]:
    root_guard.assert_current("rehearsal fixture setup")
    campaign, campaign_path, source = _write_fixture_source(
        root, root_guard=root_guard
    )
    template = json.loads(
        (lab_root / "artifacts/demo/results.jsonl").read_bytes().splitlines()[0]
    )
    profile = fixture_supervisor_profile(wall_seconds=600, max_output_bytes=100000)
    evaluator = _fixture_evaluator(template, campaign)

    per_arm_budget = {
        "model_tokens": FIXTURE_TOKENS_PER_ROLE * ROLES_PER_ROUND,
        "evaluation_attempts": ROLES_PER_ROUND,
        "cpu_build_seconds": 60 * ROLES_PER_ROUND,
        "wall_seconds": 600 * ROLES_PER_ROUND,
    }
    fixture_source = lab_root / "pvfast_lab/experiment_rehearsal.py"
    fixture_execution_identity = {
        "identity_type": "REHEARSAL_FIXTURE_SOURCE_SHA256",
        "requested": "no-model-rehearsal-fixture",
        "resolved_path": "pvfast_lab/experiment_rehearsal.py",
        "name": fixture_source.name,
        "sha256": sha256_file(fixture_source),
        "implementation_files": [],
        "dependency_closure": None,
    }
    manifest = build_experiment_manifest(
        experiment_id="rehearsal-communication-value-0001",
        preregistered_at=as_of or _utc_now(),
        # The logical campaign contract, not the scratch absolute path, so
        # identical rehearsals pin identical manifest bytes.
        campaign_path="campaigns/stwo-simd-kernel-v1/campaign.json",
        campaign=campaign,
        implementation_identity=source_file_set_identity(lab_root, EXPERIMENT_IMPLEMENTATION_FILES),
        initial_context={
            "mode": "OPEN_ENDED",
            "seed_record_id": None,
            "graph_snapshot_digest": hashlib.sha256(b"").hexdigest(),
            "treatment_difference": "INDEPENDENT_VS_GRAPH_EVIDENCE_SHARING_ONLY",
        },
        repetitions=repetitions,
        allocation_seed=17,
        per_arm_budget=per_arm_budget,
        models=[
            {
                "arm_id": "graph-coordination",
                "provider": "FIXTURE",
                "model_id": "no-model-rehearsal-fixture",
                "context_limit": 1,
                "proposal_settings": "deterministic fixture proposal",
                "pinned_versions": {"fixture": "rehearsal-1"},
            },
            {
                "arm_id": "independent-group",
                "provider": "FIXTURE",
                "model_id": "no-model-rehearsal-fixture",
                "context_limit": 1,
                "proposal_settings": "deterministic fixture proposal",
                "pinned_versions": {"fixture": "rehearsal-1"},
            },
            {
                "arm_id": "sequential-control",
                "provider": "FIXTURE",
                "model_id": "no-model-rehearsal-fixture",
                "context_limit": 1,
                "proposal_settings": "deterministic fixture proposal",
                "pinned_versions": {"fixture": "rehearsal-1"},
            },
        ],
        slot_adapters=[
            {
                "slot_id": slot_id,
                "adapter": {
                    "kind": "GENERIC_JSONL",
                    "command": ["no-model-rehearsal-fixture"],
                    "execution_identity": fixture_execution_identity,
                },
            }
            for slot_id in ("explorer-1", "falsifier-1", "blind-explorer-1")
        ],
        agent_supervisor_profile=profile,
        failure_budget=1,
    )
    manifest_artifact = _retain_preregistered_manifest(root_guard, manifest)

    report: dict[str, Any] = {
        "schema": REHEARSAL_SCHEMA,
        "truth_label": REHEARSAL_TRUTH_LABEL,
        "manifest_digest": manifest_digest(manifest),
        "manifest_artifact": manifest_artifact,
        "gates": {},
        "unexecuted_requirements": {
            "aa_host_gate": "NOT_RUN_NO_MEASUREMENT_HOST",
        },
        "arms": {},
        "blocked_dependencies": [
            "real-model execution remains unavailable until every adapter's "
            "complete dependency closure is content-addressed in the manifest "
            "and validated before dispatch",
            "the fixed coordinator does not yet execute the three declared "
            "topologies: one iterative sequential agent, isolated sibling "
            "agents, and sibling agents sharing admitted evidence",
            "multi-round evidence accumulation and sibling-isolation enforcement "
            "remain required before a real internal #107 experiment; this rehearsal "
            "executes each requested repetition as an independently retained "
            "coordinator round and proves rails only",
        ],
    }

    # Fixture-determinism check: two identical no-model rounds on fresh state
    # must produce the same decision and retained evidence shape. This does not
    # execute or substitute for the separately preregistered A/A host gate.
    aa_evidence_shapes = []
    for index in range(2):
        aa_guard = root_guard.create_child(
            f"aa-{index}", "determinism fixture creation"
        )
        aa_root = aa_guard.root
        _prepare_round_state(aa_root, root_guard=aa_guard)
        aa_campaign, aa_campaign_path, aa_source = _write_fixture_source(
            aa_root, root_guard=aa_guard
        )
        receipt = _run_round(
            campaign_path=aa_campaign_path,
            source=aa_source,
            root=aa_root,
            plan=_plan(aa_campaign, research_mode="OPEN_ENDED", seed_record_id=None, profile=profile),
            lab_root=lab_root,
            evaluator=_fixture_evaluator(template, aa_campaign),
            root_guard=aa_guard,
            work_id="a" * 64,
        )
        aa_evidence_shapes.append(_fixture_receipt_evidence_shape(receipt))
    report["gates"]["fixture_determinism"] = (
        "PASS" if aa_evidence_shapes[0] == aa_evidence_shapes[1] else "FAIL"
    )

    arm_definitions = {
        "graph-coordination": (ARM_GRAPH_COORDINATION, "OPEN_ENDED"),
        "independent-group": (ARM_INDEPENDENT_GROUP, "OPEN_ENDED"),
        "sequential-control": (ARM_SEQUENTIAL_CONTROL, "OPEN_ENDED"),
    }
    rounds_by_arm: dict[str, list[dict[str, Any]]] = {
        arm_id: [] for arm_id in arm_definitions
    }
    for repetition, block in enumerate(manifest["allocation"]["blocks"]):
        for execution_position, arm_id in enumerate(block["arm_order"], start=1):
            kind, mode = arm_definitions[arm_id]
            arm_guard = root_guard.create_child(
                f"arm-{arm_id}-{repetition + 1}", "experiment arm creation"
            )
            arm_root = arm_guard.root
            _prepare_round_state(arm_root, root_guard=arm_guard)
            arm_campaign, arm_campaign_path, arm_source = _write_fixture_source(
                arm_root, root_guard=arm_guard
            )
            seed_record_id = None
            if mode == "HUMAN_SEEDED":
                seed_path = arm_root / "seed.json"
                seed_path.write_bytes(canonical_json_bytes({
                    "title": "Rehearsal seed",
                    "summary": "A bounded fixture direction for the rehearsal round.",
                    "hypothesis": "Fixture hypothesis.",
                    "target_module": "crates/stwo/src/prover/backend/simd/fft/ifft.rs",
                    "mechanism": "Fixture mechanism.",
                    "invariants": ["Outputs remain equal."],
                    "proposed_falsification": "Compare against the reference.",
                    "references": ["urn:fixture:rehearsal"],
                    "attribution": "Rehearsal operator",
                    "admission_reason": "Bounded and executable.",
                }))
                admitted = admit_human_seed(
                    campaign_path=arm_campaign_path,
                    results_path=arm_root / "results.jsonl",
                    artifacts_root=arm_root / "artifacts",
                    graph_path=arm_root / "research-graph.jsonl",
                    seed_path=seed_path,
                    operator_id="rehearsal-operator",
                )
                seed_record_id = admitted["seed_record_id"]
            receipt = _run_round(
                campaign_path=arm_campaign_path,
                source=arm_source,
                root=arm_root,
                plan=_plan(
                    arm_campaign, research_mode=mode,
                    seed_record_id=seed_record_id, profile=profile,
                ),
                lab_root=lab_root,
                evaluator=_fixture_evaluator(template, arm_campaign),
                root_guard=arm_guard,
                work_id=hashlib.sha256(
                    f"{arm_id}:{repetition}".encode("ascii")
                ).hexdigest(),
            )
            artifacts = _guarded_regular_descendants(
                arm_guard,
                "artifacts",
                operation="experiment arm evidence inspection",
            )
            results = _load_guarded_results(arm_guard)
            usage = _executed_round_ledger(receipt, results)
            rounds_by_arm[arm_id].append({
                "repetition": repetition + 1,
                "block_id": block["block_id"],
                "execution_position": execution_position,
                "decision": receipt["decision"],
                "adapter_runs": len(receipt["adapter_runs"]),
                "receipt_artifact": receipt["receipt_artifact"],
                "results_rows": len(results),
                "retained_artifact_count": len(artifacts),
                "fixture_tokens_consumed": usage["model_tokens"],
                "usage": usage,
            })
    arms = []
    for arm_id, (kind, _) in arm_definitions.items():
        rounds = rounds_by_arm[arm_id]
        arms.append({
            "arm_id": arm_id,
            "kind": kind,
            "rounds": rounds,
            "adapter_runs": sum(item["adapter_runs"] for item in rounds),
            "results_rows": sum(item["results_rows"] for item in rounds),
            "retained_artifact_count": sum(
                item["retained_artifact_count"] for item in rounds
            ),
            "fixture_tokens_consumed": sum(
                item["fixture_tokens_consumed"] for item in rounds
            ),
        })
    report["arms"] = arms

    # Matched-budget ledger: every role and evaluation is reconstructed from
    # retained evidence. Missing work cannot receive planned-round credit.
    report["gates"]["matched_budget_ledger"] = (
        "PASS" if _matched_budget_gate(arms, manifest, repetitions) else "FAIL"
    )
    # Retention: every arm retained attempts, artifacts and a receipt.
    report["gates"]["raw_retention"] = (
        "PASS" if all(arm["results_rows"] > 0 and arm["retained_artifact_count"] > 0 for arm in arms)
        else "FAIL"
    )

    # Stopping-rule probe: a failing adapter must leave the prior graph and
    # results untouched and stay visible as retained failure evidence.
    probe_guard = root_guard.create_child(
        "stopping-probe", "stopping-rule fixture creation"
    )
    probe_root = probe_guard.root
    probe_campaign, probe_campaign_path, probe_source = _write_fixture_source(
        probe_root, root_guard=probe_guard
    )
    _prepare_round_state(probe_root, root_guard=probe_guard)
    before_graph = _read_guarded_file(
        probe_guard,
        "research-graph.jsonl",
        operation="stopping-rule initial graph inspection",
    )
    stopped = False
    try:
        _run_round(
            campaign_path=probe_campaign_path,
            source=probe_source,
            root=probe_root,
            plan=_plan(probe_campaign, research_mode="OPEN_ENDED", seed_record_id=None, profile=profile),
            lab_root=lab_root,
            evaluator=evaluator,
            root_guard=probe_guard,
            adapter=_failing_adapter,
            work_id="d" * 64,
        )
    except InfrastructureError as exc:
        stopped = str(exc) == STOPPING_PROBE_MESSAGE
    final_graph = _read_guarded_file(
        probe_guard,
        "research-graph.jsonl",
        operation="final evidence inspection",
    )
    final_results = _read_guarded_file(
        probe_guard,
        "results.jsonl",
        operation="final evidence inspection",
        missing_ok=True,
    )
    final_artifacts = _guarded_regular_descendants(
        probe_guard,
        "artifacts",
        operation="final evidence inspection",
    )
    report["gates"]["stopping_rule_probe"] = (
        "PASS"
        if stopped
        and final_graph == before_graph
        and final_results is None
        and sum(PurePosixPath(path).name == "failure.json" for path in final_artifacts) == 1
        else "FAIL"
    )

    report["verdict"] = (
        "REHEARSAL_MECHANICS_VERIFIED_NOT_AN_EXPERIMENT"
        if all(value == "PASS" for value in report["gates"].values())
        else "REHEARSAL_GATE_FAILED"
    )
    return report

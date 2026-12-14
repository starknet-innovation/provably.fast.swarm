"""Contained, evaluator-owned build preparation for internal whole-proof patches.

This module does not score or dispatch work. It turns a retained patch into one
source-bound executable while keeping candidate compilation in the existing
credential-free systemd sandbox.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
from pathlib import Path, PurePosixPath
from typing import Any

from .candidate_command import CandidateCommandSandbox
from .core import (
    InfrastructureError,
    _candidate_execution_workspace,
    clean_environment,
    host_facts,
    prepare_isolated_cargo_home,
)
from .evaluator_candidate_runner import _private_source_clone
from .internal_source_policy import (
    build_input_counts,
    InternalSourcePolicy,
    _declared_paths,
    apply_internal_patch,
    load_internal_policy,
)
from .proof_supervision import MAX_PROOF_EXECUTABLE_BYTES
from .rust_toolchain import BUILD_PATH, rust_toolchain_identity
from .executable_runtime import executable_runtime_identity
from .cargo_cache import cargo_cache_identity


WORKER_RELATIVE_PATH = Path("crates/privacy_prove/src/bin/privacy_prove_stdout.rs")
EXECUTABLE_NAME = "privacy_prove_stdout"
# The proof body the worker includes: a patch may add its own copy here (a new file under an
# editable root); otherwise the evaluator stages the default. SCORER_CODE lists the default, so
# the scorer identity pins its bytes.
WORKLOAD_RELATIVE_PATH = Path("crates/privacy_prove/src/pvfast_workload.rs")
DEFAULT_WORKLOAD = Path(__file__).resolve().parents[1] / "proof_workload" / "pvfast_workload.rs"
# The internal #292 large-Cairo guard worker, built from the same patched tree when requested.
GUARD_WORKER_RELATIVE_PATH = Path("crates/stwo_run_and_prove/src/bin/cairo_prove_stdout.rs")
GUARD_EXECUTABLE_NAME = "cairo_prove_stdout"
CARGO_FAILURE_EXIT_CODE = 101
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_COMPILER_FAILURE_MARKERS = (
    "internal compiler error",
    "the compiler unexpectedly panicked",
    "rustc unexpectedly panicked",
    "thread 'rustc' panicked",
)


class CandidateBuildRejected(RuntimeError):
    """The admitted candidate could not build within the frozen build contract."""

    def __init__(self, reason_code: str) -> None:
        super().__init__(reason_code)
        self.reason_code = reason_code


def _has_source_error(log_path: Path) -> bool:
    """Accept only a structured candidate source error, never a compiler panic."""
    try:
        lines = log_path.read_text(encoding="utf-8", errors="strict").splitlines()
    except (OSError, UnicodeError) as exc:
        raise InfrastructureError("candidate compile diagnostic is unreadable") from exc
    source_error = False
    for line in lines:
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            if any(marker in line.lower() for marker in _COMPILER_FAILURE_MARKERS):
                raise InfrastructureError("compiler panicked while diagnosing candidate source")
            continue
        if not isinstance(record, dict):
            continue
        message = record.get("message")
        if record.get("reason") != "compiler-message" or not isinstance(message, dict):
            continue
        message_text = message.get("message")
        if isinstance(message_text, str) and any(
            marker in message_text.lower() for marker in _COMPILER_FAILURE_MARKERS
        ):
            raise InfrastructureError("compiler panicked while diagnosing candidate source")
        spans = message.get("spans")
        if message.get("level") == "error" and isinstance(spans, list) and any(
            isinstance(span, dict)
            and span.get("is_primary") is True
            and _is_candidate_source_path(span.get("file_name"))
            for span in spans
        ):
            source_error = True
    return source_error


def _is_candidate_source_path(value: Any) -> bool:
    if not isinstance(value, str) or not value or "\\" in value:
        return False
    path = PurePosixPath(value)
    if path.suffix != ".rs":
        return False
    if path.is_absolute():
        return path.is_relative_to(PurePosixPath("/run/pvfast-candidate/source"))
    return ".." not in path.parts and ".cargo" not in path.parts


def _pinned_text(source: Path, relative: str) -> str:
    """The file as the pinned commit has it; empty for a new file or outside a checkout."""
    import subprocess

    completed = subprocess.run(
        ["git", "-c", "core.hooksPath=/dev/null", "-C", str(source), "show", f"HEAD:{relative}"],
        env=clean_environment({}), stdin=subprocess.DEVNULL, capture_output=True, timeout=60,
    )
    return completed.stdout.decode("utf-8", errors="strict") if completed.returncode == 0 else ""


def _reject_external_compile_inputs(source: Path, changed_paths: list[str]) -> None:
    """Reject net-new Rust constructs that can read files outside the admitted source tree.

    The pinned prover already uses `env!`, `include_bytes!`, `#[path]` and `std::fs` in a
    few files; an edit may keep those, never add one.
    """
    for relative in changed_paths:
        if not relative.endswith(".rs"):
            continue  # manifests: the source policy limits them to workspace dependencies
        path = source / relative
        try:
            text = path.read_text(encoding="utf-8", errors="strict")
            pinned = _pinned_text(source, relative)
        except (OSError, UnicodeError) as exc:
            raise InfrastructureError("candidate source is unreadable after admission") from exc
        if any(current > base for current, base in
               zip(build_input_counts(text), build_input_counts(pinned))):
            raise CandidateBuildRejected("BUILD_INPUT_OUTSIDE_CONTRACT")


def _diagnose_build_failure(
    sandbox: CandidateCommandSandbox,
    command: list[str],
    *,
    cwd: Path,
    environment: dict[str, str],
    workspace: Path,
    output_dir: Path,
) -> None:
    diagnostic_command = [*command, "--message-format=json"]
    diagnostic_log = workspace / "build-diagnostic.log"
    result = sandbox(
        diagnostic_command,
        cwd=cwd,
        env=environment,
        timeout_seconds=2400,
        max_log_bytes=1024 * 1024,
        log_path=diagnostic_log,
    )
    if not diagnostic_log.is_file() or diagnostic_log.is_symlink():
        raise InfrastructureError("candidate compile diagnostic is unavailable")
    retained_log = output_dir / "build-diagnostic.log"
    _install_log(diagnostic_log, retained_log)
    if result.timed_out or result.output_exceeded or result.returncode != CARGO_FAILURE_EXIT_CODE:
        raise InfrastructureError("candidate compile failure could not be attributed to source")
    if not _has_source_error(retained_log):
        raise InfrastructureError("Cargo failed without a structured source error")
    raise CandidateBuildRejected("BUILD_FAILED")


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _builder_code_hashes() -> dict[str, str]:
    directory = Path(__file__).parent
    return {f"{name}_code_sha256": _sha256(directory / filename) for name, filename in (
        ("builder", "internal_candidate_build.py"),
        ("source_policy", "internal_source_policy.py"),
        ("public_preflight", "public_preflight.py"),
        ("sandbox", "candidate_command.py"),
        ("core", "core.py"),
        ("clone", "evaluator_candidate_runner.py"),
        ("rust_toolchain", "rust_toolchain.py"),
        ("executable_runtime", "executable_runtime.py"),
        ("cargo_cache", "cargo_cache.py"),
    )}


def _install_file(source: Path, destination: Path, *, max_bytes: int,
                  executable: bool) -> str:
    """Copy a completed regular artifact into private evaluator-owned storage."""
    if destination.exists() or destination.is_symlink():
        raise InfrastructureError("candidate build artifact destination already exists")
    descriptor = os.open(source, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        metadata = os.fstat(descriptor)
        # Cargo may hard-link the final binary to its deps artifact. The build
        # unit has exited; the copy below checks source identity again.
        if (not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink < 1
                or (executable and not metadata.st_mode & 0o111)
                or (executable and metadata.st_size == 0)
                or metadata.st_size > max_bytes):
            raise InfrastructureError("candidate build artifact is not a bounded regular file")
        output = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC,
                         0o500 if executable else 0o400)
        try:
            digest = hashlib.sha256()
            remaining = metadata.st_size
            while remaining:
                chunk = os.read(descriptor, min(remaining, 1024 * 1024))
                if not chunk:
                    raise InfrastructureError("candidate build output changed while copying")
                offset = 0
                while offset < len(chunk):
                    written = os.write(output, chunk[offset:])
                    if written <= 0:
                        raise InfrastructureError("candidate build output copy was interrupted")
                    offset += written
                digest.update(chunk)
                remaining -= len(chunk)
            after = os.fstat(descriptor)
            if os.read(descriptor, 1) or (
                after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns
            ) != (metadata.st_dev, metadata.st_ino, metadata.st_size, metadata.st_mtime_ns):
                raise InfrastructureError("candidate build output changed while copying")
            os.fsync(output)
        except BaseException:
            destination.unlink(missing_ok=True)
            raise
        finally:
            os.close(output)
        try:
            os.chmod(destination, 0o500 if executable else 0o400)
            directory = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        except BaseException:
            destination.unlink(missing_ok=True)
            raise
        return digest.hexdigest()
    finally:
        os.close(descriptor)


def _install_executable(source: Path, destination: Path) -> str:
    try:
        metadata = source.stat(follow_symlinks=False)
    except OSError as exc:
        raise InfrastructureError("candidate build executable is unavailable") from exc
    if stat.S_ISREG(metadata.st_mode) and metadata.st_size > MAX_PROOF_EXECUTABLE_BYTES:
        raise CandidateBuildRejected("BUILD_ARTIFACT_LIMIT")
    return _install_file(
        source, destination, max_bytes=MAX_PROOF_EXECUTABLE_BYTES, executable=True
    )


def _install_log(source: Path, destination: Path) -> str:
    return _install_file(source, destination, max_bytes=1024 * 1024, executable=False)


def _stage_worker(source: Path, injected: Path, expected_sha256: str, label: str) -> None:
    """Copy an evaluator-owned worker into the patched clone, read-only and digest-checked."""
    if injected.exists() or injected.is_symlink():
        raise InfrastructureError(f"candidate source already contains the {label}")
    injected.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, injected, follow_symlinks=False)
    injected.chmod(0o444)
    if _sha256(injected) != expected_sha256:
        raise InfrastructureError(f"staged {label} bytes changed")


def build_internal_candidate(
    *, attempt_id: str, patch: bytes, expected_patch_sha256: str, pristine_source: Path,
    aggregate_root: Path, worker_source: Path, expected_worker_sha256: str,
    cargo: Path, rustc: Path, expected_toolchain_digest: str,
    cargo_cache_home: Path, expected_cargo_cache_digest: str, output_dir: Path,
    guard_worker_source: Path | None = None, expected_guard_worker_sha256: str | None = None,
) -> dict[str, Any]:
    """Build an admitted patch without granting it evaluator write/network access.

    The caller owns the aggregate tmpfs and output directory, and must pin the
    worker source and toolchain in its scorer identity. No candidate executable
    runs here. A no-change A/A control uses a separate pristine build path.
    With a guard worker, the same contained command also builds the candidate's
    large-Cairo guard executable from the same patched tree.
    """
    if os.geteuid() != 0:
        raise InfrastructureError("candidate build requires evaluator root")
    return _build_internal_candidate(
        attempt_id=attempt_id, patch=patch, expected_patch_sha256=expected_patch_sha256,
        pristine_source=pristine_source, aggregate_root=aggregate_root,
        worker_source=worker_source, expected_worker_sha256=expected_worker_sha256,
        cargo=cargo, rustc=rustc, expected_toolchain_digest=expected_toolchain_digest,
        cargo_cache_home=cargo_cache_home,
        expected_cargo_cache_digest=expected_cargo_cache_digest,
        output_dir=output_dir, policy=load_internal_policy(),
        guard_worker_source=guard_worker_source,
        expected_guard_worker_sha256=expected_guard_worker_sha256,
    )


def _build_internal_candidate(
    *, attempt_id: str, patch: bytes, expected_patch_sha256: str, pristine_source: Path,
    aggregate_root: Path, worker_source: Path, expected_worker_sha256: str,
    cargo: Path, rustc: Path, expected_toolchain_digest: str,
    cargo_cache_home: Path, expected_cargo_cache_digest: str, output_dir: Path,
    policy: InternalSourcePolicy, guard_worker_source: Path | None = None,
    expected_guard_worker_sha256: str | None = None,
) -> dict[str, Any]:
    if (not _SHA256.fullmatch(expected_patch_sha256)
            or not _SHA256.fullmatch(expected_worker_sha256)
            or not _SHA256.fullmatch(expected_toolchain_digest)
            or not _SHA256.fullmatch(expected_cargo_cache_digest)):
        raise InfrastructureError("candidate build input digest is malformed")
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", attempt_id):
        raise InfrastructureError("candidate build attempt identity is malformed")
    if _sha256(worker_source) != expected_worker_sha256:
        raise InfrastructureError("evaluator-owned proof worker bytes changed")
    if not worker_source.is_file() or worker_source.is_symlink():
        raise InfrastructureError("evaluator-owned proof worker is not a regular file")
    # Invariant: like the proof worker, the guard worker is evaluator-owned bytes, a regular
    # file (never a link) matching the digest the caller pinned, checked before any clone or
    # build; `_stage_worker` checks the staged copy again.
    guard = guard_worker_source is not None
    if guard != (expected_guard_worker_sha256 is not None):
        raise InfrastructureError("guard worker source and digest must be given together")
    if guard:
        if not _SHA256.fullmatch(expected_guard_worker_sha256):
            raise InfrastructureError("candidate build input digest is malformed")
        if not guard_worker_source.is_file() or guard_worker_source.is_symlink():
            raise InfrastructureError("evaluator-owned guard worker is not a regular file")
        if _sha256(guard_worker_source) != expected_guard_worker_sha256:
            raise InfrastructureError("evaluator-owned guard worker bytes changed")
    if not cargo.is_file() or not rustc.is_file() or cargo.is_symlink() or rustc.is_symlink():
        raise InfrastructureError("pinned Rust toolchain is unavailable")
    if output_dir.is_symlink() or not output_dir.is_dir() \
            or output_dir.stat().st_uid != os.geteuid() \
            or output_dir.stat().st_mode & 0o077 or any(output_dir.iterdir()):
        raise InfrastructureError("candidate build output directory is not private")
    if aggregate_root.is_symlink() or not aggregate_root.is_dir():
        raise InfrastructureError("candidate build workspace is unavailable")
    if (not isinstance(patch, bytes) or not patch or len(patch) > policy.max_patch_bytes
            or hashlib.sha256(patch).hexdigest() != expected_patch_sha256):
        raise InfrastructureError("stored patch bytes do not match the admission digest or limit")
    _declared_paths(patch, policy)

    attempt_suffix = hashlib.sha256(
        f"{attempt_id}:{expected_patch_sha256}".encode("ascii")
    ).hexdigest()[:24]
    attempt = aggregate_root / f"internal-build-{attempt_suffix}"
    campaign = {"upstream": {"commit": policy.commit, "repository": policy.repository}}
    cargo_sha256, rustc_sha256 = _sha256(cargo), _sha256(rustc)
    toolchain = rust_toolchain_identity(cargo, rustc)
    if toolchain["digest"] != expected_toolchain_digest:
        raise InfrastructureError("selected Rust toolchain differs from the frozen scorer")
    cargo_cache = cargo_cache_identity(cargo_cache_home)
    if cargo_cache["digest"] != expected_cargo_cache_digest:
        raise InfrastructureError("offline Cargo cache differs from the frozen scorer")
    linker = toolchain["programs"]["linker"]["path"]
    builder_code = _builder_code_hashes()
    if not DEFAULT_WORKLOAD.is_file() or DEFAULT_WORKLOAD.is_symlink():
        raise InfrastructureError("evaluator-owned default proof body is not a regular file")
    default_workload_sha256 = _sha256(DEFAULT_WORKLOAD)
    machine = host_facts()
    with _candidate_execution_workspace(attempt) as workspace:
        with _private_source_clone(pristine_source, workspace, campaign) as candidate:
            canonical, receipt = apply_internal_patch(
                patch, candidate, policy=policy, expected_sha256=expected_patch_sha256)
            if canonical != patch:
                raise InfrastructureError("candidate patch bytes changed after source preflight")
            _reject_external_compile_inputs(candidate, receipt["changed_paths"])
            # A season's base can carry its own proof body (the provable season's is the memory
            # frontier's): a patch that leaves it alone builds that copy, as the participant
            # instructions do (`test -e ... || cp`). The default is only for a base without one.
            workload = candidate / WORKLOAD_RELATIVE_PATH
            workload_origin = ("candidate" if WORKLOAD_RELATIVE_PATH.as_posix()
                               in receipt["changed_paths"]
                               else "base" if workload.exists() or workload.is_symlink()
                               else "default")
            if workload_origin == "default":
                _stage_worker(DEFAULT_WORKLOAD, workload, default_workload_sha256,
                              "default proof body")
            workload_sha256 = _sha256(workload)
            _stage_worker(worker_source, candidate / WORKER_RELATIVE_PATH,
                          expected_worker_sha256, "proof worker")
            if guard:
                _stage_worker(guard_worker_source, candidate / GUARD_WORKER_RELATIVE_PATH,
                              expected_guard_worker_sha256, "guard worker")

            cargo_home = workspace / "cargo-home"
            target = workspace / "target"
            prepare_isolated_cargo_home(cargo_home, source=cargo_cache_home)
            target.mkdir(mode=0o700)
            sandbox = CandidateCommandSandbox(
                unit_prefix=f"pvfast-internal-{attempt_suffix}",
                canonical_source=pristine_source,
                aggregate_root=aggregate_root,
                evaluator_state=(Path("/run/credentials"), Path("/etc/provably-fast"),
                                 Path("/var/lib/provably-fast/dispatcher"),
                                 Path("/var/lib/provably-fast/evidence"), output_dir),
            )
            # The clone lives at workspace/candidate-source-*/source. The sandbox
            # binds the direct child of workspace, not the inner Git root.
            sandbox.prepare_source(candidate.parent)
            environment = clean_environment({
                "CARGO_HOME": str(cargo_home), "CARGO_TARGET_DIR": str(target),
                "RUSTC": str(rustc), "RUSTC_WRAPPER": "", "RUSTC_WORKSPACE_WRAPPER": "",
                "CARGO_INCREMENTAL": "0",
                "PATH": BUILD_PATH,
                "RUSTFLAGS": ("-C target-cpu=native -C opt-level=3 -C codegen-units=1 "
                              f"-C linker={linker}"),
            })
            environment.update({"LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "TERM": "dumb"})
            environment.pop("SDKROOT", None)
            command = [str(cargo), "build", "--release", "--offline", "--locked",
                       "-p", "privacy-prove", "--bin", EXECUTABLE_NAME]
            if guard:
                command += ["-p", "stwo-run-and-prove", "--bin", GUARD_EXECUTABLE_NAME]
            result = sandbox(
                command,
                cwd=candidate, env=environment, timeout_seconds=2400,
                max_log_bytes=1024 * 1024, log_path=workspace / "build.log",
            )
            raw_log = workspace / "build.log"
            if not raw_log.is_file() or raw_log.is_symlink():
                raise InfrastructureError("contained candidate build log is unavailable")
            log_path = output_dir / "build.log"
            log_digest = _install_log(raw_log, log_path)
            if result.timed_out or result.output_exceeded:
                raise CandidateBuildRejected("BUILD_LIMIT_EXCEEDED")
            if result.returncode == CARGO_FAILURE_EXIT_CODE:
                _diagnose_build_failure(
                    sandbox,
                    command,
                    cwd=candidate,
                    environment=environment,
                    workspace=workspace,
                    output_dir=output_dir,
                )
            if result.returncode != 0:
                raise InfrastructureError("contained Cargo build returned an unexpected status")
            if (_sha256(cargo) != cargo_sha256 or _sha256(rustc) != rustc_sha256
                    or rust_toolchain_identity(cargo, rustc) != toolchain
                    or toolchain["digest"] != expected_toolchain_digest):
                raise InfrastructureError("selected Rust toolchain changed during candidate build")
            if cargo_cache_identity(cargo_cache_home) != cargo_cache:
                raise InfrastructureError("offline Cargo cache changed during candidate build")
            if (builder_code != _builder_code_hashes()
                    or _sha256(DEFAULT_WORKLOAD) != default_workload_sha256):
                raise InfrastructureError("evaluator build code changed during candidate build")
            built = target / "release" / EXECUTABLE_NAME
            binary_digest = _install_executable(built, output_dir / EXECUTABLE_NAME)
            executable_runtime = executable_runtime_identity(output_dir / EXECUTABLE_NAME)
            guard_receipt = {}
            if guard:
                installed = output_dir / GUARD_EXECUTABLE_NAME
                guard_receipt = {
                    "guard_worker_source_sha256": expected_guard_worker_sha256,
                    "guard_executable_sha256": _install_executable(
                        target / "release" / GUARD_EXECUTABLE_NAME, installed),
                    "guard_executable_runtime": executable_runtime_identity(installed),
                }
            return {
                "schema": "provably.fast/internal-candidate-build/v1",
                "truth_label": "CONTAINED_BUILD_NOT_A_PROOF_RESULT",
                "attempt_id": attempt_id,
                "source_policy_sha256": policy.sha256,
                "base_commit": policy.commit,
                "base_tree": policy.tree,
                "patch_sha256": expected_patch_sha256,
                "changed_paths": receipt["changed_paths"],
                "preflight_receipt_digest": receipt["receipt_digest"],
                "worker_source_sha256": expected_worker_sha256,
                "workload_origin": workload_origin,
                "workload_source_sha256": workload_sha256,
                "cargo_sha256": cargo_sha256,
                "rustc_sha256": rustc_sha256,
                "rust_toolchain": toolchain,
                "cargo_cache": cargo_cache,
                "cargo_lock_sha256": _sha256(candidate / "Cargo.lock"),
                "build_command": command,
                "build_environment": {name: environment[name] for name in (
                    "CARGO_NET_OFFLINE", "CARGO_INCREMENTAL", "RUSTC", "RUSTFLAGS", "PATH",
                )},
                "host": machine,
                **builder_code,
                "build_log_sha256": log_digest,
                "executable_sha256": binary_digest,
                "executable_runtime": executable_runtime,
                **guard_receipt,
            }

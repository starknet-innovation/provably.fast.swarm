"""Evaluator-owned Linux proof timing diagnostic for internal issue #224.

This is not a public candidate runner or a scoring path. Executable bytes,
input, profile, and output directory must be supplied by the evaluator.
"""
from __future__ import annotations

import dataclasses
import hashlib
import os
import platform
import selectors
import stat
import subprocess
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, Iterator
from uuid import uuid4

from .oracle_containment import CgroupSupervisedSeam
from .oracle_worker import GroupProbe, TeardownOutcome
from .executable_runtime import ExecutableRuntimeError, executable_runtime_identity
from .supervision import TERMINAL_HOLD_PATH


MAX_PROOF_EXECUTABLE_BYTES = 256 * 1024**2
# A proof worker's stderr past this ends its run as the worker's failure (PROOF_STDERR_LIMIT).
STDERR_CEILING_BYTES = 64 * 1024


class ProofSupervisionError(RuntimeError):
    """No trustworthy proof timing or bytes were produced."""


class ProofWorkerFailure(ProofSupervisionError):
    """The supervised worker itself failed after a trustworthy launch boundary."""

    def __init__(self, reason_code: str, message: str) -> None:
        super().__init__(message)
        self.reason_code = reason_code


class _ProofDrainTimeout(ProofSupervisionError):
    """The launcher drain expired before final worker accounting was available."""


@dataclasses.dataclass(frozen=True)
class ProofTimingDiagnostic:
    """Diagnostic observations, not a internal #224 scored t1 or publishable result."""

    proof_path: Path
    proof_sha256: str
    proof_bytes: int
    staged_executable_sha256: str
    input_sha256: str
    input_bytes: int
    input_delivery: str
    worker_main_wall_seconds: float
    started_monotonic: float
    worker_main_finished_monotonic: float
    durable_finished_monotonic: float
    durable_wall_seconds: float
    containment: dict[str, Any]
    # The worker's own run (systemd main start through main exit), when the seam reports it.
    worker_main_lifetime_seconds: float | None = None
    # The seam's advisory run profile (phase markers, memory samples and hardware counts), when it
    # keeps one.
    run_profile: dict[str, Any] | None = None
    timing_boundary: str = "DIAGNOSTIC_PARENT_PRE_SPAWN_THROUGH_WORKER_MAIN_EXIT"


@contextmanager
def _private_output_dir(
    output_dir: Path, workspace_root: Path
) -> Iterator[tuple[Path, int, int]]:
    """Hold a private directory and its stable evaluator-owned parent open."""
    if output_dir.is_symlink():
        raise ProofSupervisionError("proof output directory must be a real directory")
    target = output_dir.resolve(strict=True)
    workspace = workspace_root.resolve(strict=True)
    if target == workspace or target.is_relative_to(workspace):
        raise ProofSupervisionError("proof output directory is candidate-writable")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    parent_fd = os.open(target.parent, flags)
    try:
        parent = os.fstat(parent_fd)
        if parent.st_uid != os.geteuid() or parent.st_mode & 0o022:
            raise ProofSupervisionError("proof output parent must be evaluator-owned and non-writable")
        directory_fd = os.open(target.name, flags, dir_fd=parent_fd)
        try:
            info = os.fstat(directory_fd)
            entry = os.stat(target.name, dir_fd=parent_fd, follow_symlinks=False)
            if (
                not stat.S_ISDIR(info.st_mode)
                or (info.st_dev, info.st_ino) != (entry.st_dev, entry.st_ino)
                or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o700
            ):
                raise ProofSupervisionError("proof output directory must be evaluator-owned mode 0700")
            yield target, directory_fd, parent_fd
        finally:
            os.close(directory_fd)
    finally:
        os.close(parent_fd)


def _read_evaluator_executable(executable: Path, workspace_root: Path) -> bytes:
    """Stage only bounded, immutable evaluator-owned bytes outside the candidate tree."""
    path = executable.resolve(strict=True)
    workspace = workspace_root.resolve(strict=True)
    if path.is_relative_to(workspace):
        raise ProofSupervisionError("executable is inside the candidate workspace")
    fd = os.open(executable, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_uid != os.geteuid()
            or before.st_mode & 0o022
            or not 0 < before.st_size <= MAX_PROOF_EXECUTABLE_BYTES
        ):
            raise ProofSupervisionError("executable is not a bounded evaluator-owned file")
        with os.fdopen(fd, "rb", closefd=False) as handle:
            contents = handle.read(MAX_PROOF_EXECUTABLE_BYTES + 1)
        after = os.fstat(fd)
        if (
            len(contents) != before.st_size
            or (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
            != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
        ):
            raise ProofSupervisionError("executable changed while being staged")
        return contents
    finally:
        os.close(fd)


def _digest_open_file(fd: int) -> tuple[str, int]:
    os.lseek(fd, 0, os.SEEK_SET)
    digest = hashlib.sha256()
    total = 0
    while chunk := os.read(fd, 1024 * 1024):
        digest.update(chunk)
        total += len(chunk)
    return digest.hexdigest(), total


@contextmanager
def _prepared_input(
    input_file: Path, target: Path, directory: int, max_input_bytes: int
) -> Iterator[tuple[Path, str, int, Callable[[], None]]]:
    """Bind only one private, owned, immutable input through worker teardown.

    The retained result requires the same path, inode, mode, link count, size,
    metadata, and bytes before launch and after teardown. Byte comparison uses
    SHA-256 collision resistance; this is an integrity check for evaluator-owned
    input, not a proof that candidate code is trustworthy.
    """
    if input_file.is_symlink() or input_file.parent.resolve(strict=True) != target:
        raise ProofSupervisionError("prepared input must be a direct private file")
    name = input_file.name
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
    try:
        before = os.fstat(fd)
        entry = os.stat(name, dir_fd=directory, follow_symlinks=False)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_uid != os.geteuid()
            or before.st_nlink != 1
            or stat.S_IMODE(before.st_mode) != 0o444
            or not 0 < before.st_size <= max_input_bytes
            or (before.st_dev, before.st_ino) != (entry.st_dev, entry.st_ino)
        ):
            raise ProofSupervisionError("prepared input is not a bounded evaluator-owned file")
        digest, size = _digest_open_file(fd)
        if size != before.st_size:
            raise ProofSupervisionError("prepared input changed while being read")
        os.fsync(fd)
        os.fsync(directory)

        def verify() -> None:
            after = os.fstat(fd)
            try:
                current = os.stat(name, dir_fd=directory, follow_symlinks=False)
            except OSError as exc:
                raise ProofSupervisionError("prepared input disappeared") from exc
            new_digest, new_size = _digest_open_file(fd)
            identity = lambda value: (
                value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns,
                value.st_ctime_ns, stat.S_IMODE(value.st_mode), value.st_nlink,
            )
            if (
                identity(after) != identity(before)
                or (current.st_dev, current.st_ino) != (before.st_dev, before.st_ino)
                or new_digest != digest
                or new_size != size
            ):
                raise ProofSupervisionError("prepared input identity changed during proof run")

        yield target / name, digest, size, verify
    finally:
        os.close(fd)


def _verified_staged_sha256(staged: str, expected: bytes) -> str:
    """Bind the read-only staged inode and bytes before launching it."""
    fd = os.open(staged, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_size != len(expected)
            or before.st_mode & 0o222
        ):
            raise ProofSupervisionError("staged executable identity is invalid")
        with os.fdopen(fd, "rb", closefd=False) as handle:
            actual = handle.read(len(expected) + 1)
        after = os.fstat(fd)
        if (
            actual != expected
            or (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
            != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
        ):
            raise ProofSupervisionError("staged executable bytes changed")
        return hashlib.sha256(actual).hexdigest()
    finally:
        os.close(fd)


def _persist_reopen_proof(
    output_dir: Path, directory: int, parent: int, proof: bytes
) -> tuple[Path, str]:
    """Persist under the validated directory inode; reject namespace or byte swaps."""
    name = f"proof-{uuid4().hex}.bin"
    created = False
    fd = os.open(
        name,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
        0o400,
        dir_fd=directory,
    )
    created = True
    try:
        # Keep the original inode open until the reopened bytes are checked.
        with os.fdopen(fd, "wb", closefd=False) as handle:
            handle.write(proof)
            handle.flush()
            os.fsync(handle.fileno())
            original = os.fstat(handle.fileno())
        reopened = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
        try:
            metadata = os.fstat(reopened)
            if (
                not stat.S_ISREG(metadata.st_mode)
                or metadata.st_nlink != 1
                or (metadata.st_dev, metadata.st_ino)
                != (original.st_dev, original.st_ino)
            ):
                raise ProofSupervisionError("proof output identity is invalid")
            with os.fdopen(reopened, "rb", closefd=False) as handle:
                actual = handle.read(len(proof) + 1)
            if actual != proof or metadata.st_size != len(proof):
                raise ProofSupervisionError("reopened proof bytes were substituted")
            os.fsync(reopened)
        finally:
            os.close(reopened)
        os.fsync(directory)
        try:
            entry = os.stat(output_dir.name, dir_fd=parent, follow_symlinks=False)
        except OSError as exc:
            raise ProofSupervisionError("proof output directory was replaced") from exc
        owned = os.fstat(directory)
        if (entry.st_dev, entry.st_ino) != (owned.st_dev, owned.st_ino):
            raise ProofSupervisionError("proof output directory was replaced")
        return output_dir / name, hashlib.sha256(actual).hexdigest()
    except BaseException:
        if created:
            os.unlink(name, dir_fd=directory)
            os.fsync(directory)
        raise
    finally:
        os.close(fd)


def _read_bounded_stdout(
    process: subprocess.Popen[bytes], seam: CgroupSupervisedSeam, *,
    deadline: float, max_proof_bytes: int,
) -> bytes:
    if process.stdout is None:
        raise ProofSupervisionError("supervised proof stdout is unavailable")
    output = bytearray()
    drain_deadline = deadline + seam.post_response_grace_seconds
    with selectors.DefaultSelector() as selector:
        selector.register(process.stdout, selectors.EVENT_READ)
        while selector.get_map():
            now = time.monotonic()
            endpoint = seam.worker_main_exit_time()
            if endpoint is not None and (endpoint > deadline or endpoint > now):
                raise ProofWorkerFailure("PROOF_TIMEOUT", "proof worker-main exceeded wall limit")
            remaining = (drain_deadline if endpoint is not None or now >= deadline else deadline) - now
            if remaining <= 0:
                if endpoint is not None:
                    raise ProofSupervisionError(
                        "proof output or terminal accounting exceeded drain limit"
                    )
                raise ProofWorkerFailure(
                    "PROOF_TIMEOUT", "proof worker-main exceeded wall limit"
                )
            for key, _ in selector.select(timeout=min(remaining, 0.05)):
                # Read at most one byte beyond the semantic proof limit. This
                # lets the evaluator classify an oversized proof without also
                # tripping the independent containment stream ceiling.
                chunk = os.read(
                    key.fileobj.fileno(),
                    min(65536, max_proof_bytes + 1 - len(output)),
                )
                if not chunk:
                    selector.unregister(key.fileobj)
                    continue
                seam.account_stdout_bytes(len(chunk))
                output.extend(chunk)
                if len(output) > max_proof_bytes:
                    raise ProofWorkerFailure(
                        "PROOF_OUTPUT_LIMIT", "proof output exceeded byte limit"
                    )
    if not output:
        raise ProofWorkerFailure("PROOF_OUTPUT_MISSING", "proof process produced no bytes")
    return bytes(output)


def _require_clean_teardown(
    outcome: TeardownOutcome,
    evidence: dict[str, Any],
    pending_worker_failure: ProofWorkerFailure | None = None,
    pending_infrastructure_failure: bool = False,
) -> None:
    """Require trusted teardown, then distinguish worker behavior from host failure."""
    cleaned_up = (
        outcome.confirmed_empty
        and evidence.get("cgroup_identity_bound") is True
        and evidence.get("accounting_started") is True
        and evidence.get("cleanup_verified") is True
        and evidence.get("workspace_removed") is True
    )
    unit_gone = (evidence.get("cleanup_verified") is True
                 and evidence.get("workspace_removed") is True)
    if outcome.limit_failure == "STDERR_LIMIT" and unit_gone and not pending_infrastructure_failure:
        # Every stderr byte is the worker's own and the drain counted them all (a failed or
        # unfinished drain is ACCOUNTING_FAILED instead), and nothing else in the unit can write
        # 64 KiB. The seam stops the unit the moment the ceiling is passed: before systemd records
        # the worker's exit (no terminal facts, the stop-post hold read as a descendant), or for an
        # early flood before the cgroup is even bound. The unit and its workspace being gone is
        # the evidence that matters. Job 1ed3a91a read as our failure four times otherwise.
        raise ProofWorkerFailure("PROOF_STDERR_LIMIT", "proof worker exceeded its stderr limit")
    if (
        not cleaned_up
        or outcome.limit_failure is not None
        or evidence.get("cgroup_terminal_facts") is None
        or not isinstance(evidence.get("terminal"), dict)
    ):
        raise ProofSupervisionError("proof process tree or cgroup accounting was not clean")
    if outcome.descendants is GroupProbe.UNKNOWN or not outcome.worker_status_known:
        raise ProofSupervisionError("proof process tree or worker exit status was unavailable")
    if pending_infrastructure_failure:
        raise ProofSupervisionError("proof diagnostic failed before worker classification")
    if outcome.descendants is GroupProbe.SURVIVORS or outcome.descendant_pids:
        raise ProofWorkerFailure(
            "PROOF_PROCESS_TREE_VIOLATION", "proof process tree contained a descendant process"
        )
    if pending_worker_failure is not None:
        raise pending_worker_failure
    if outcome.exit_code != 0:
        raise ProofWorkerFailure(
            "PROOF_PROCESS_FAILED", f"proof worker exited with status {outcome.exit_code}"
        )
    terminal = evidence["terminal"]
    if (terminal.get("Result") != "success"
            or terminal.get("ExecMainCode") != "1"
            or terminal.get("ExecMainStatus") != "0"):
        raise ProofSupervisionError(
            "proof process tree or cgroup accounting had inconsistent terminal status"
        )


def run_proof_diagnostic(
    executable: Path,
    *,
    input_bytes: bytes,
    workspace_root: Path,
    output_dir: Path,
    wall_seconds: int,
    max_proof_bytes: int,
    memory_bytes: int = 8 * 1024**3,
    count_hardware: bool = False,
) -> ProofTimingDiagnostic:
    """Diagnose worker-main time; return only after clean teardown and proof fsync.

    This does not implement internal #224's scored t1, which requires the tree to be
    empty and durable proof output. Neither timing value is a public score.
    """
    if wall_seconds < 1 or not 1 <= max_proof_bytes <= 128 * 1024**2:
        raise ProofSupervisionError("invalid proof diagnostic budget")
    if not isinstance(input_bytes, bytes) or len(input_bytes) > 1024**2:
        raise ProofSupervisionError("proof input must be at most 1 MiB of evaluator bytes")
    with _private_output_dir(output_dir, workspace_root) as (target, directory, parent):
        return _run_proof_diagnostic(
            executable, input_bytes=input_bytes, prepared_input=None,
            workspace_root=workspace_root,
            target=target, directory=directory, parent=parent,
            wall_seconds=wall_seconds, max_proof_bytes=max_proof_bytes,
            memory_bytes=memory_bytes, count_hardware=count_hardware,
        )


def run_prepared_proof_diagnostic(
    executable: Path,
    *,
    prepared_input_file: Path,
    max_input_bytes: int,
    workspace_root: Path,
    output_dir: Path,
    wall_seconds: int,
    max_proof_bytes: int,
    memory_bytes: int = 8 * 1024**3,
    count_hardware: bool = False,
) -> ProofTimingDiagnostic:
    """Diagnose a file-backed proof input; this is not a public scorer. With `count_hardware` the
    run's hardware events are counted, which costs it a few tenths of a percent of wall time, so a
    timed run never counts."""
    if wall_seconds < 1 or not 1 <= max_proof_bytes <= 128 * 1024**2:
        raise ProofSupervisionError("invalid proof diagnostic budget")
    if type(max_input_bytes) is not int or not 1 <= max_input_bytes <= 8 * 1024**3:
        raise ProofSupervisionError("invalid prepared input byte limit")
    with _private_output_dir(output_dir, workspace_root) as (target, directory, parent):
        with _prepared_input(
            prepared_input_file, target, directory, max_input_bytes
        ) as prepared:
            return _run_proof_diagnostic(
                executable, input_bytes=None, prepared_input=prepared,
                workspace_root=workspace_root, target=target,
                directory=directory, parent=parent, wall_seconds=wall_seconds,
                max_proof_bytes=max_proof_bytes, memory_bytes=memory_bytes,
                count_hardware=count_hardware,
            )


def _run_proof_diagnostic(
    executable: Path, *, input_bytes: bytes | None,
    prepared_input: tuple[Path, str, int, Callable[[], None]] | None,
    workspace_root: Path,
    target: Path, directory: int, parent: int, wall_seconds: int,
    max_proof_bytes: int, memory_bytes: int, count_hardware: bool = False,
) -> ProofTimingDiagnostic:
    try:
        runtime_identity = executable_runtime_identity(executable)
        terminal_hold_identity = executable_runtime_identity(TERMINAL_HOLD_PATH)
    except ExecutableRuntimeError as exc:
        raise ProofSupervisionError("proof executable runtime closure is unavailable") from exc
    runtime_files = (
        TERMINAL_HOLD_PATH,
        *(Path(record["path"]) for record in runtime_identity["libraries"]),
        *(Path(record["path"]) for record in terminal_hold_identity["libraries"]),
    )
    executable_bytes = _read_evaluator_executable(executable, workspace_root)
    if (input_bytes is None) == (prepared_input is None):
        raise ProofSupervisionError("proof input mode is ambiguous")
    input_sha256 = (
        hashlib.sha256(input_bytes).hexdigest()
        if input_bytes is not None else prepared_input[1]
    )
    cpu_affinity = (
        tuple(sorted(os.sched_getaffinity(0))) if platform.system() == "Linux" else ()
    )
    if platform.system() == "Linux" and not cpu_affinity:
        raise ProofSupervisionError("evaluator CPU affinity is unavailable")
    seam = CgroupSupervisedSeam(
        workspace_root,
        wall_seconds=wall_seconds,
        cpu_affinity=cpu_affinity,
        stdout_bytes=max(4096, max_proof_bytes + 1),
        # Room for a panic on every thread (job 1ed3a91a's prover printed 6,042 bytes) to end the
        # run by itself, as PROOF_PROCESS_FAILED, and for the phase markers.
        stderr_bytes=STDERR_CEILING_BYTES,
        memory_bytes=memory_bytes,
        environment_allowlist=(),
        read_only_input=prepared_input[0] if prepared_input is not None else None,
        read_only_runtime_files=runtime_files,
        count_hardware=count_hardware,
    )
    process: subprocess.Popen[bytes] | None = None
    writer: threading.Thread | None = None
    writer_failed = threading.Event()
    outcome: TeardownOutcome | None = None
    proof: bytes | None = None
    pending_error: BaseException | None = None
    try:
        staged = seam.stage_executable(executable_bytes)
        staged_executable_sha256 = _verified_staged_sha256(staged, executable_bytes)
        started = time.monotonic()  # Before candidate-linked spawn, never at READY.
        process = seam.launch([staged], env={})
        deadline = started + wall_seconds

        def send_input() -> None:
            assert process is not None and process.stdin is not None
            try:
                process.stdin.write(input_bytes)
                process.stdin.close()
            except (OSError, ValueError):
                writer_failed.set()

        if input_bytes is not None:
            writer = threading.Thread(target=send_input, daemon=True)
            writer.start()
        else:
            assert process.stdin is not None
            process.stdin.close()
        proof = _read_bounded_stdout(
            process, seam, deadline=deadline, max_proof_bytes=max_proof_bytes
        )
        while process.poll() is None and time.monotonic() < deadline + seam.post_response_grace_seconds:
            time.sleep(0.01)
        if process.poll() is None:
            # The systemd-run launcher can outlive worker-main while systemd
            # records terminal accounting or runs ExecStopPost. Teardown owns
            # the authoritative worker-alive distinction; keep this pending
            # error infrastructural unless that evidence says the worker was
            # still alive.
            raise _ProofDrainTimeout(
                "proof launcher or terminal accounting exceeded drain limit"
            )
    except BaseException as exc:
        pending_error = exc
    finally:
        if process is not None:
            outcome = seam.teardown(process, wait_for_exit=False, wait_budget=0.0)
            for handle in (process.stdin, process.stdout, process.stderr):
                if handle is not None:
                    handle.close()
        else:
            seam.cleanup_unlaunched()
        if writer is not None:
            writer.join(timeout=1)
    if outcome is None:
        if pending_error is not None:
            raise pending_error
        raise ProofSupervisionError("proof launcher produced no teardown record")
    evidence = seam.evidence()
    pending_worker_failure = (
        pending_error if isinstance(pending_error, ProofWorkerFailure) else None
    )
    recovered_exit = seam.worker_main_exit_time()
    if pending_worker_failure is not None:
        if (
            pending_worker_failure.reason_code == "PROOF_TIMEOUT"
            and (recovered_exit is None or recovered_exit <= deadline)
        ):
            # A deadline poll can run before systemd publishes worker-main's
            # exit timestamp. Teardown performs the final accounting refresh,
            # so only retain the inferred timeout when that endpoint is late.
            pending_worker_failure = None
    elif (
        isinstance(pending_error, _ProofDrainTimeout)
        and recovered_exit is not None
        and recovered_exit > deadline
    ):
        pending_worker_failure = ProofWorkerFailure(
            "PROOF_TIMEOUT", "proof worker-main exceeded wall limit"
        )
    _require_clean_teardown(
        outcome,
        evidence,
        pending_worker_failure,
        pending_error is not None and pending_worker_failure is None,
    )
    if pending_error is not None:
        raise ProofSupervisionError(f"proof diagnostic failed: {pending_error}") from pending_error
    assert proof is not None
    if writer_failed.is_set() or (writer is not None and writer.is_alive()):
        raise ProofSupervisionError("proof input delivery did not complete")
    durable_observed = time.monotonic()
    try:
        wall = seam.measured_wall_seconds(started, durable_observed)
    except (OSError, RuntimeError, ValueError) as exc:
        raise ProofSupervisionError(f"proof worker-main timing is unavailable: {exc}") from exc
    if wall > wall_seconds:
        raise ProofWorkerFailure("PROOF_TIMEOUT", "proof worker-main exceeded wall limit")
    worker_finished = seam.worker_main_exit_time()
    if worker_finished is None:
        raise ProofSupervisionError("proof worker-main endpoint is unavailable")
    lifetime = getattr(seam, "worker_main_lifetime_seconds", None)
    lifetime = lifetime(started) if lifetime is not None else None
    if prepared_input is not None:
        prepared_input[3]()
    proof_path, proof_sha256 = _persist_reopen_proof(target, directory, parent, proof)
    durable_finished = time.monotonic()  # Only after reopened proof and directory fsync.
    return ProofTimingDiagnostic(
        proof_path=proof_path,
        proof_sha256=proof_sha256,
        proof_bytes=len(proof),
        staged_executable_sha256=staged_executable_sha256,
        input_sha256=input_sha256,
        input_bytes=len(input_bytes) if input_bytes is not None else prepared_input[2],
        input_delivery="STDIN" if input_bytes is not None else "READ_ONLY_BIND",
        worker_main_wall_seconds=wall,
        started_monotonic=started,
        worker_main_finished_monotonic=worker_finished,
        durable_finished_monotonic=durable_finished,
        durable_wall_seconds=durable_finished - started,
        containment=evidence,
        worker_main_lifetime_seconds=lifetime,
        run_profile=seam.run_profile() if hasattr(seam, "run_profile") else None,
    )

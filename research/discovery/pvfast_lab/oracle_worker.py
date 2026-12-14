#!/usr/bin/env python3
"""Evaluator-owned oracle worker protocol.

The parent (this module, trusted, outside every candidate edit surface) launches
an untrusted candidate worker as a subprocess and communicates through a bounded,
versioned binary framing protocol. The parent owns inputs, reference outputs,
timing, ordering, limits, classification, and evidence. The worker only computes.

Framing (little-endian):
  request:  [u32 length][u8 version][u64 request_id][u8 op][u32 input_len][input bytes]
  response: [u32 length][u8 version][u64 request_id][u8 status][u32 output_len][output bytes]

The worker binary is built from the candidate's edit surface and is expected to
read framed requests on stdin and write framed responses on stdout. All other
output is ignored; all file-system writes by the worker are irrelevant to the
protocol (the parent reads only framed stdout).

Containment invariants (see docs/ORACLE_WORKER_PROTOCOL.md):
  - The worker is its own session/process-group leader; its pid IS the pgid.
  - A pgid cannot be recycled while any member exists. The unreaped direct
    child (alive or zombie) is therefore an identity anchor: while it exists,
    killpg provably targets the worker's own group. Signals are only ever
    sent while the anchor exists; after reaping, confirmation is probe-only
    (signal 0), which can never hit an unrelated recycled group.
  - Descendant detection enumerates group members other than the child while
    the anchor exists (the evaluator template never forks, so any other
    member is a worker descendant); the enumeration never signals.
"""
from __future__ import annotations

import enum
import hashlib
import os
import random
import select
import signal
import stat
import struct
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Sequence

PROTOCOL_VERSION = 1
# A log-22 verification frame is exactly 16 MiB of field elements plus the
# header, so the ceiling must sit above that while staying a hard bound.
MAX_FRAME_BYTES = 64 * 1024 * 1024  # 64 MiB per frame
MAX_BATCH_REQUESTS = 64
SNAPSHOT_COMMITMENT_HEADER_BYTES = 4
SNAPSHOT_COMMITMENT_ENTRY_BYTES = 8 + hashlib.sha256().digest_size
# Preserve the reviewed legacy containment/evidence default for callers that do
# not yet configure the protocol from an exact request stream. Worker launches
# below use a request-derived budget instead of enforcing this campaign shape.
MAX_TOTAL_OUTPUT_BYTES = (
    32 * 4 * (1 << 22)
    + 2
    * (
        SNAPSHOT_COMMITMENT_HEADER_BYTES
        + MAX_BATCH_REQUESTS * SNAPSHOT_COMMITMENT_ENTRY_BYTES
    )
    + 260
)
# A separate ceiling bounds the complete response wire stream (payloads plus
# headers) without coupling future campaigns to the legacy 32-request,
# log-22 workload.
ABSOLUTE_MAX_TOTAL_OUTPUT_BYTES = 4 * 1024 * 1024 * 1024
MAX_WORKER_BYTES = 256 * 1024 * 1024
DEFAULT_WALL_SECONDS = 120
REQUEST_HEADER = struct.Struct("<IBQBI")
RESPONSE_HEADER = struct.Struct("<IBQBI")
# The header struct is unaligned (little-endian, packed): 4+1+8+1+4 = 18 bytes.
assert REQUEST_HEADER.size == 18 and RESPONSE_HEADER.size == 18

OP_IFFT = 1
OP_FFT = 2
OP_PREPARE_IFFT = 3
OP_PREPARE_FFT = 4
OP_PREPARED_IFFT = 5
OP_PREPARED_FFT = 6
OP_PRELOAD_IFFT = 7
OP_PRELOAD_FFT = 8
OP_RUN_PRELOADED_IFFT = 9
OP_RUN_PRELOADED_FFT = 10
OP_FETCH_PRELOADED_IFFT = 11
OP_FETCH_PRELOADED_FFT = 12
OP_CONFIGURE_PINNED_RUNTIME = 13
OP_RUN_DEFERRED_IFFT = 14
OP_RUN_DEFERRED_FFT = 15

WORKER_STATUS_OK = 0
# Bounded time for a worker to exit after returning every expected response.
POST_RESPONSE_GRACE_SECONDS = 5.0
# Grace granted to the OS to reap SIGKILLed members: a zombie executes
# nothing and is not a containment threat, but orphan reaping is starved on
# a busy host, so confirmation polls for a bounded window before failing.
REAPING_GRACE_SECONDS = 5.0


@dataclass
class OracleRequest:
    request_id: int
    op: int
    input_bytes: bytes


def protocol_output_budget(requests: Sequence[OracleRequest]) -> int:
    """Derive a conservative aggregate response bound from one request stream."""
    total = sum(len(request.input_bytes) for request in requests)
    for request in requests:
        if request.op in {OP_RUN_PRELOADED_IFFT, OP_RUN_PRELOADED_FFT}:
            if len(request.input_bytes) == 4:
                count = struct.unpack("<I", request.input_bytes)[0]
                total += (
                    SNAPSHOT_COMMITMENT_HEADER_BYTES
                    + count * SNAPSHOT_COMMITMENT_ENTRY_BYTES
                )
        elif request.op in {OP_RUN_DEFERRED_IFFT, OP_RUN_DEFERRED_FFT}:
            total += 4
    return max(total, 1)


@dataclass
class OracleResponse:
    request_id: int
    status: int
    output_bytes: bytes


@dataclass
class WorkerResult:
    status: str  # COMPLETED | WORKER_EARLY_EXIT | WORKER_TIMEOUT | ...
    reason: str
    responses: list[OracleResponse] = field(default_factory=list)
    wall_seconds: float = 0.0
    expected_count: int = 0
    observed_count: int = 0
    worker_sha256: str = ""
    exit_code: int | None = None
    containment: dict[str, Any] | None = None
    setup_seconds: float = 0.0


class GroupProbe(enum.Enum):
    """Explicit outcome of examining the worker's process group."""

    SURVIVORS = "survivors"  # members other than the direct child were seen
    EMPTY = "empty"          # no members other than the direct child
    UNKNOWN = "unknown"      # examination failed; nothing may be concluded


@dataclass
class TeardownOutcome:
    confirmed_empty: bool        # group proven empty after teardown
    descendants: GroupProbe      # what the anchored enumeration saw
    descendant_pids: set[int]    # pids of other members (empty if none/unknown)
    exit_code: int | None        # worker exit code, once reaped
    worker_was_alive: bool       # worker was still executing at teardown start
    # Evaluator-owned resource/accounting boundary that fired (cgroup mode):
    # a limit breach means the attempt cannot be trusted and is classified
    # infrastructure; it is never a candidate rejection.
    limit_failure: str | None = None
    # False when no authoritative worker exit status could be recovered (the
    # unit was collected before its terminal properties were readable and the
    # launcher's own status conflates the worker with stop-job races). The
    # process-group seam always knows its child's status (True).
    worker_status_known: bool = True


class WaitedTeardownStatus(enum.Enum):
    INFRASTRUCTURE_FAILED = "INFRASTRUCTURE_FAILED"
    WORKER_PROTOCOL_VIOLATION = "WORKER_PROTOCOL_VIOLATION"
    WORKER_TIMEOUT = "WORKER_TIMEOUT"


@dataclass(frozen=True)
class WaitedTeardownOverride:
    status: WaitedTeardownStatus
    reason: str


def _waited_teardown_override(
    outcome: TeardownOutcome,
    *,
    context: str,
    descendants_reason: str,
    alive_reason: str,
) -> WaitedTeardownOverride | None:
    """Apply the trusted-boundary precedence before reading worker output.

    Evaluator-owned limits and unconfirmed cleanup dominate candidate-attributed
    descendant or timeout outcomes; only a clean boundary may use worker status.
    """
    if outcome.limit_failure is not None:
        return WaitedTeardownOverride(
            WaitedTeardownStatus.INFRASTRUCTURE_FAILED,
            "worker exceeded its evaluator-owned resource boundary: "
            f"{outcome.limit_failure}",
        )
    if not outcome.confirmed_empty:
        return WaitedTeardownOverride(
            WaitedTeardownStatus.INFRASTRUCTURE_FAILED,
            f"worker containment could not be confirmed {context}",
        )
    if outcome.descendants is GroupProbe.SURVIVORS:
        return WaitedTeardownOverride(
            WaitedTeardownStatus.WORKER_PROTOCOL_VIOLATION,
            descendants_reason,
        )
    if outcome.worker_was_alive:
        return WaitedTeardownOverride(
            WaitedTeardownStatus.WORKER_TIMEOUT,
            alive_reason,
        )
    if not outcome.worker_status_known:
        return WaitedTeardownOverride(
            WaitedTeardownStatus.INFRASTRUCTURE_FAILED,
            "worker exit status could not be determined: the unit was collected "
            "before its terminal status was readable",
        )
    return None


def _frame_request(req: OracleRequest) -> bytes:
    header = REQUEST_HEADER.pack(
        REQUEST_HEADER.size + len(req.input_bytes),
        PROTOCOL_VERSION,
        req.request_id,
        req.op,
        len(req.input_bytes),
    )
    return header + req.input_bytes


def _parse_response_header(buf: bytes) -> tuple[int, int, int, int, int] | None:
    if len(buf) < RESPONSE_HEADER.size:
        return None
    frame_len, version, request_id, status, output_len = RESPONSE_HEADER.unpack_from(buf, 0)
    if version != PROTOCOL_VERSION:
        return None
    if frame_len > MAX_FRAME_BYTES:
        return None
    return frame_len, version, request_id, status, output_len


def generate_fresh_input(log_size: int, salt: int) -> bytes:
    """Generate a fresh, deterministic, salted input for an IFFT of the given size.

    Every word is a valid M31 field element (0 .. 2**31 - 2 inclusive). The salt
    is owned by the evaluator parent and changes per attempt, so a candidate
    cannot precompute outputs for the verification inputs.
    """
    n = 1 << log_size
    rng = random.Random(salt * 1_000_003 + log_size)
    words = [rng.randrange(0, 2**31 - 1) for _ in range(n)]
    return b"".join(struct.pack("<I", w) for w in words)


SHAKE256_M31_INPUT_V1 = "shake256-m31-v1"
_M31 = 2**31 - 1
_M31_HIGH_BYTE_TABLE = bytes(value & 0x7F for value in range(256))


def generate_fresh_input_shake256(log_size: int, salt: int) -> bytes:
    """Generate deterministic, canonical M31 words for evaluator-owned inputs.

    The versioned seed separates this stream from other SHAKE-256 uses; log size
    and nonnegative salt select one reproducible stream. Each aligned word is
    below the M31 modulus, with the excluded sentinel resampled from a separate
    replacement domain. This is test-input generation, not a source of secret
    randomness or a claim about candidate cryptographic security. Changing the
    framing or reduction requires a new campaign generator version.
    """
    if (
        type(log_size) is not int
        or not 4 <= log_size <= 23
        or type(salt) is not int
        or salt < 0
    ):
        raise ValueError("SHAKE256 input requires a bounded log size and integer salt")
    seed = (
        b"pvfast-oracle-input-shake256-m31-v1\0"
        + str(log_size).encode("ascii")
        + b"\0"
        + str(salt).encode("ascii")
    )
    payload = bytearray(hashlib.shake_256(seed).digest(4 << log_size))
    payload[3::4] = payload[3::4].translate(_M31_HIGH_BYTE_TABLE)
    marker = struct.pack("<I", _M31)
    offset = payload.find(marker)
    while offset >= 0:
        if offset % 4 == 0:
            counter = 0
            while True:
                if counter >= 16:
                    raise ValueError("SHAKE256 replacement rejection bound exceeded")
                replacement = int.from_bytes(
                    hashlib.shake_256(
                        seed
                        + b"\0replacement\0"
                        + offset.to_bytes(8, "little")
                        + counter.to_bytes(4, "little")
                    ).digest(4),
                    "little",
                ) & _M31
                if replacement != _M31:
                    payload[offset : offset + 4] = struct.pack("<I", replacement)
                    break
                counter += 1
        offset = payload.find(marker, offset + 1)
    return bytes(payload)


def generate_protocol_input(protocol: dict[str, Any], log_size: int, salt: int) -> bytes:
    if "input_generation" not in protocol:
        return generate_fresh_input(log_size, salt)
    generator = protocol["input_generation"]
    if generator == SHAKE256_M31_INPUT_V1:
        return generate_fresh_input_shake256(log_size, salt)
    raise ValueError("unsupported oracle input generator")


def transpose_simd_lanes(payload: bytes, log_size: int) -> bytes:
    """Return the pinned FFT caller layout without executing candidate code.

    The Stwo SIMD FFT consumes 16-word lanes in the same ``abc <-> cba``
    permutation that the evaluator-owned Rust oracle uses for correctness.
    Preparing that layout here keeps it outside the measured interval and out
    of the candidate's editable ``simd/fft/mod.rs`` surface.
    """
    lane_bytes = 16 * 4
    if (
        not isinstance(log_size, int)
        or isinstance(log_size, bool)
        or log_size < 4
        or len(payload) != (1 << log_size) * 4
        or len(payload) % lane_bytes != 0
    ):
        raise ValueError("SIMD transpose input does not match its log size")
    # The pinned kernels need no caller transpose at the cached size.
    if log_size == 16:
        return payload
    log_n_vecs = log_size - 4
    half = log_n_vecs // 2
    lanes = [
        payload[offset : offset + lane_bytes]
        for offset in range(0, len(payload), lane_bytes)
    ]
    for a in range(1 << half):
        for b in range(1 << (log_n_vecs & 1)):
            for c in range(1 << half):
                i = (a << (log_n_vecs - half)) | (b << half) | c
                j = (c << (log_n_vecs - half)) | (b << half) | a
                if i < j:
                    lanes[i], lanes[j] = lanes[j], lanes[i]
    return b"".join(lanes)


def _child_is_reaped(process: subprocess.Popen) -> bool:
    # returncode stays None until a wait/poll reaps the child; reading it does
    # not reap. While it is None the child (alive or zombie) anchors the pgid.
    return process.returncode is not None


def _child_is_zombie(process: subprocess.Popen) -> bool:
    """True when the direct child has exited but is not yet reaped."""
    if _child_is_reaped(process):
        return False
    try:
        out = subprocess.run(
            ["/bin/ps", "-o", "stat=", "-p", str(process.pid)],
            capture_output=True, text=True, timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return out.stdout.strip().startswith("Z")


def _enumerate_other_members(process: subprocess.Popen) -> tuple[GroupProbe, set[int]]:
    """Enumerate the worker's process-group members other than the direct child.

    Ownership is only provable while the child anchors the pgid, which is
    exactly when this is called. Enumeration reads `ps` and never signals, so
    it is safe regardless; the caller decides what to do with the result.
    """
    try:
        out = subprocess.run(
            ["/bin/ps", "-A", "-o", "pgid=,pid="],
            capture_output=True, text=True, timeout=15,
        )
    except (OSError, subprocess.TimeoutExpired):
        return GroupProbe.UNKNOWN, set()
    if out.returncode != 0:
        return GroupProbe.UNKNOWN, set()
    members: set[int] = set()
    for line in out.stdout.splitlines():
        parts = line.split()
        if len(parts) != 2:
            continue
        try:
            pgid, pid = int(parts[0]), int(parts[1])
        except ValueError:
            continue
        if pgid == process.pid and pid != process.pid:
            members.add(pid)
    return (GroupProbe.SURVIVORS if members else GroupProbe.EMPTY), members


def _probe_until_empty(pgid: int) -> bool:
    """Probe-only confirmation that the group is empty (never signals)."""
    grace_deadline = time.monotonic() + REAPING_GRACE_SECONDS
    while True:
        try:
            os.killpg(pgid, 0)
        except ProcessLookupError:
            return True
        except (PermissionError, OSError):
            return False
        if time.monotonic() >= grace_deadline:
            return False
        time.sleep(0.05)


def _reap_direct_child(process: subprocess.Popen) -> None:
    try:
        process.kill()
    except (ProcessLookupError, OSError):
        pass
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        pass


def _signal_group_while_anchored(process: subprocess.Popen) -> None:
    # Precondition: the direct child is unreaped, so the pgid is provably the
    # worker's own group and cannot have been recycled.
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        pass


def _teardown_group(
    process: subprocess.Popen, *, wait_for_exit: bool, wait_budget: float
) -> TeardownOutcome:
    """Terminate the worker tree under the identity anchor and confirm empty.

    Signals are sent only while the unreaped child anchors the pgid. Once the
    anchor is gone the numeric id may be recycled by an unrelated process, so
    the only thing ever sent afterwards is the harmless signal-0 probe. If the
    worker is the group's sole member and a clean exit code is wanted, the
    child is allowed to exit (and is reaped) first; that empties the group,
    leaving nothing that would need a post-reap signal.
    """
    probe_state, members = _enumerate_other_members(process)
    anchored = not _child_is_reaped(process)
    # Liveness must be observed before any teardown step reaps the child.
    worker_was_alive = anchored and not _child_is_zombie(process)
    exit_code = process.returncode
    confirmed = True

    if not anchored:
        # The anchor was released elsewhere: never signal this id again.
        confirmed = _probe_until_empty(process.pid)
    elif probe_state is not GroupProbe.EMPTY or not wait_for_exit:
        # Descendants present (or unknowable): kill the group while the
        # anchor proves the id is ours, then reap the child.
        _signal_group_while_anchored(process)
        _reap_direct_child(process)
        exit_code = process.returncode
        confirmed = _probe_until_empty(process.pid)
    else:
        # Group is child-only: waiting to reap the child empties the group,
        # so no post-reap signal is ever needed.
        try:
            process.wait(timeout=max(0.0, wait_budget))
        except subprocess.TimeoutExpired:
            # Still executing: the live child anchors the id; kill safely.
            _signal_group_while_anchored(process)
            _reap_direct_child(process)
            exit_code = process.returncode
            confirmed = _probe_until_empty(process.pid)
        else:
            exit_code = process.returncode
            confirmed = _probe_until_empty(process.pid)
    return TeardownOutcome(
        confirmed_empty=confirmed,
        descendants=probe_state,
        descendant_pids=members,
        exit_code=exit_code,
        worker_was_alive=worker_was_alive,
    )


def _read_executable(path: Path) -> bytes:
    """Snapshot one bounded regular executable from an already-open descriptor.

    Supported hosts provide ``O_NOFOLLOW``, so the opened path cannot be a
    symlink. The caller executes only a private copy of these returned bytes,
    never the mutable source path.
    """
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(path, flags)
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            raise OSError("worker executable is not a regular file")
        if metadata.st_size <= 0 or metadata.st_size > MAX_WORKER_BYTES:
            raise OSError("worker executable size is outside the allowed range")
        with os.fdopen(descriptor, "rb", closefd=False) as handle:
            content = handle.read(MAX_WORKER_BYTES + 1)
        if len(content) > MAX_WORKER_BYTES:
            raise OSError("worker executable exceeds its byte limit")
        return content
    finally:
        os.close(descriptor)


class ProcessGroupContainment:
    """The default, explicitly non-contained boundary (process group).

    Keeps the merged behavior exactly: signals only while the unreaped child
    anchors the pgid, anchored ps enumeration for descendant detection, and
    probe-only confirmation afterwards. A descendant that calls setsid()
    escapes this boundary; the limitation is recorded in evidence and in the
    protocol document, and closing it is the cgroup adapter's job (internal issue #90).
    """

    kind = "process-group"
    claimed = False
    handles_staging = False
    known_limitation = "descendant setsid() escapes the process group (internal issue #90)"
    timing_boundary = (
        "EVALUATOR_START_THROUGH_POST_TEARDOWN_OBSERVATION_INCLUDING_IPC"
    )

    def launch(self, argv: Sequence[str], *, env: dict[str, str]) -> subprocess.Popen:
        return subprocess.Popen(
            list(argv),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,  # logs are not protocol evidence
            env=env,
            start_new_session=True,  # worker tree gets its own process group
        )

    def teardown(
        self, process: subprocess.Popen, *, wait_for_exit: bool, wait_budget: float
    ) -> TeardownOutcome:
        return _teardown_group(
            process, wait_for_exit=wait_for_exit, wait_budget=wait_budget
        )

    def evidence(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "claimed": self.claimed,
            "known_limitation": self.known_limitation,
            "timing_boundary": self.timing_boundary,
            "timing_endpoint": "POST_TEARDOWN_OBSERVATION_MONOTONIC",
        }


def _post_response_deadline(
    containment: Any,
    *,
    wall_deadline: float,
    protocol_grace_deadline: float,
    observed_now: float,
) -> float:
    """Keep accounting-only drain outside the candidate execution budget.

    The wall deadline remains authoritative unless the containment boundary has
    observed that the worker main exited on time. Only then may the evaluator
    wait through its own terminal-accounting hold.
    """
    endpoint_reader = getattr(containment, "worker_main_exit_time", None)
    if endpoint_reader is None:
        return protocol_grace_deadline
    endpoint = endpoint_reader()
    if endpoint is None or endpoint > wall_deadline or endpoint > observed_now:
        return protocol_grace_deadline
    drain_grace = getattr(
        containment, "post_response_grace_seconds", POST_RESPONSE_GRACE_SECONDS
    )
    return max(protocol_grace_deadline, endpoint + drain_grace)


def run_oracle_worker(
    worker_path: Path,
    requests: Sequence[OracleRequest],
    *,
    wall_seconds: float = DEFAULT_WALL_SECONDS,
    max_output_bytes: int = MAX_FRAME_BYTES,
    containment: Any = None,
    untimed_prefix_requests: int = 0,
    timed_response_requests: int | None = None,
    max_total_output_bytes: int | None = None,
    record_service_window: bool = False,
) -> WorkerResult:
    """Launch a worker, send requests, collect responses, and classify the outcome.

    The parent owns the clock, ordering, limits, and classification. Worker
    exit code is never trusted as proof of completion: COMPLETED requires all
    expected responses with matching request_id echoes, zero unsolicited
    trailing bytes, no surviving process-group members, and a clean worker
    exit inside the wall budget.
    """
    containment = containment if containment is not None else ProcessGroupContainment()
    if (
        not isinstance(untimed_prefix_requests, int)
        or isinstance(untimed_prefix_requests, bool)
        or not 0 <= untimed_prefix_requests <= len(requests)
        or (untimed_prefix_requests > 0 and untimed_prefix_requests == len(requests))
    ):
        return WorkerResult(
            "INFRASTRUCTURE_FAILED",
            "untimed prefix request count is outside the request stream",
        )
    if timed_response_requests is not None and (
        not isinstance(timed_response_requests, int)
        or isinstance(timed_response_requests, bool)
        or untimed_prefix_requests <= 0
        or timed_response_requests <= 0
        or untimed_prefix_requests + timed_response_requests >= len(requests)
    ):
        return WorkerResult(
            "INFRASTRUCTURE_FAILED",
            "timed response request count must identify a bounded middle phase",
        )
    if record_service_window and timed_response_requests is None:
        return WorkerResult(
            "INFRASTRUCTURE_FAILED",
            "service window requires a bounded timed response phase",
        )
    try:
        worker_bytes = _read_executable(worker_path)
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        return WorkerResult(
            "INFRASTRUCTURE_FAILED", f"worker executable is unavailable: {exc}"
        )
    worker_sha256 = hashlib.sha256(worker_bytes).hexdigest()
    expected = list(requests)
    aggregate_output_budget = (
        protocol_output_budget(expected)
        if max_total_output_bytes is None
        else max_total_output_bytes
    )
    if (
        not isinstance(aggregate_output_budget, int)
        or isinstance(aggregate_output_budget, bool)
        or aggregate_output_budget <= 0
        or aggregate_output_budget > ABSOLUTE_MAX_TOTAL_OUTPUT_BYTES
    ):
        return WorkerResult(
            "INFRASTRUCTURE_FAILED",
            "aggregate response output bound must be a positive integer within the absolute ceiling",
            worker_sha256=worker_sha256,
        )
    protocol_wire_budget = (
        aggregate_output_budget + len(expected) * RESPONSE_HEADER.size
    )
    if protocol_wire_budget > ABSOLUTE_MAX_TOTAL_OUTPUT_BYTES:
        return WorkerResult(
            "INFRASTRUCTURE_FAILED",
            "complete response wire budget exceeds the absolute ceiling",
            worker_sha256=worker_sha256,
        )
    configure_stdout = getattr(containment, "configure_protocol_stdout", None)
    if configure_stdout is not None:
        try:
            configure_stdout(
                response_count=len(expected),
                aggregate_payload_bytes=aggregate_output_budget,
                response_header_bytes=RESPONSE_HEADER.size,
            )
        except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
            return WorkerResult(
                "INFRASTRUCTURE_FAILED",
                f"cannot configure protocol stdout containment: {exc}",
                worker_sha256=worker_sha256,
            )
    # The writer thread cannot raise into the parent; a pipe failure is
    # captured here and surfaced in the typed reason of any non-completed
    # outcome instead of being swallowed.
    writer_error: list[BaseException] = []
    release_measured_requests = threading.Event()
    release_suffix_requests = threading.Event()
    if untimed_prefix_requests == 0:
        release_measured_requests.set()
    if timed_response_requests is None:
        release_suffix_requests.set()

    private_fd: int | None = None
    private_name: str | None = None
    staged_by_seam = bool(getattr(containment, "handles_staging", False))
    try:
        if staged_by_seam:
            private_name = containment.stage_executable(worker_bytes)
        else:
            private_fd, private_name = tempfile.mkstemp(prefix="pvfast-oracle-worker.")
        if private_fd is not None:
            with os.fdopen(private_fd, "wb", closefd=True) as private:
                private_fd = None  # fdopen owns and closes the descriptor.
                private.write(worker_bytes)
                private.flush()
                os.fsync(private.fileno())
            os.chmod(private_name, 0o500)
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        cleanup_unlaunched = getattr(containment, "cleanup_unlaunched", None)
        if cleanup_unlaunched is not None:
            try:
                cleanup_unlaunched()
            except Exception:
                pass
        if private_fd is not None:
            try:
                os.close(private_fd)
            except OSError:
                pass
        if private_name is not None:
            try:
                os.unlink(private_name)
            except FileNotFoundError:
                pass
        return WorkerResult(
            "INFRASTRUCTURE_FAILED", f"cannot stage worker executable: {exc}"
        )
    assert private_name is not None

    start = time.monotonic()
    try:
        process = containment.launch(
            [private_name],
            env={"PVFAST_ORACLE_WORKER": "1", "PATH": os.defpath},
        )
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        cleanup_unlaunched = getattr(containment, "cleanup_unlaunched", None)
        if cleanup_unlaunched is not None:
            try:
                cleanup_unlaunched()
            except Exception:
                pass
        if not staged_by_seam:
            try:
                os.unlink(private_name)
            except FileNotFoundError:
                pass
        return WorkerResult("INFRASTRUCTURE_FAILED", f"cannot launch worker: {exc}")

    responses: list[OracleResponse] = []
    writer: threading.Thread | None = None
    total_output_bytes = 0
    measured_start: float | None = start if untimed_prefix_requests == 0 else None
    measured_finish: float | None = None
    try:
        # Requests are written by a dedicated thread. Writing from the main
        # thread while the worker writes responses would deadlock once either
        # pipe's kernel buffer fills (responses reach megabytes).
        def write_requests() -> None:
            try:
                for index, req in enumerate(expected):
                    if index == untimed_prefix_requests:
                        release_measured_requests.wait()
                    if (
                        timed_response_requests is not None
                        and index
                        == untimed_prefix_requests + timed_response_requests
                    ):
                        release_suffix_requests.wait()
                    process.stdin.write(_frame_request(req))
                    if (
                        untimed_prefix_requests > 0
                        and index < untimed_prefix_requests
                    ) or (
                        timed_response_requests is not None
                        and index
                        < untimed_prefix_requests + timed_response_requests
                    ):
                        process.stdin.flush()
                process.stdin.flush()
                process.stdin.close()  # signal: no more requests
            except (OSError, ValueError) as exc:
                writer_error.append(exc)  # surfaced by the read side's verdict

        writer = threading.Thread(target=write_requests, daemon=True)
        writer.start()

        def done(status: str, reason: str, responses: list[OracleResponse], t0: float,
                 exit_code: int | None = None) -> WorkerResult:
            # Join the writer first so a pipe failure is deterministically visible
            # in the retained reason instead of racing the classification. The
            # join is a bounded grace for a daemon whose peer is gone: a blocked
            # write fails the moment the worker dies, so this returns in
            # milliseconds in practice and never waits on a live worker.
            release_measured_requests.set()
            release_suffix_requests.set()
            if writer is not None and writer.is_alive():
                writer.join(timeout=1.0)
            if writer_error and status != "COMPLETED":
                reason = f"{reason}; request writer failed: {writer_error[0]!r}"
            observed_finish = time.monotonic()
            duration_start = measured_start if measured_start is not None else t0
            duration_endpoint = (
                measured_finish if measured_finish is not None else observed_finish
            )
            duration = duration_endpoint - duration_start
            timing = getattr(containment, "measured_wall_seconds", None)
            if (
                status == "COMPLETED"
                and timing is not None
                and timed_response_requests is None
            ):
                try:
                    duration = timing(duration_start, observed_finish)
                except (OSError, RuntimeError, ValueError) as exc:
                    status = "INFRASTRUCTURE_FAILED"
                    reason = f"worker timing endpoint is unavailable: {exc}"
            return WorkerResult(
                status, reason, responses, duration,
                len(expected), len(responses), worker_sha256, exit_code,
                containment.evidence(),
                max(0.0, duration_start - t0),
            )

        def finalize(status: str, reason: str, responses: list[OracleResponse],
                     t0: float, exit_code: int | None = None) -> WorkerResult:
            """Single containment-aware exit for every terminal path.

            Unconfirmed containment downgrades any verdict: surviving
            candidate code could tamper with the retained evidence. Hidden
            descendants (the evaluator template never forks) are disqualifying
            no matter what else happened.
            """
            outcome = containment.teardown(process, wait_for_exit=False, wait_budget=0.0)
            if outcome.limit_failure is not None:
                return done(
                    "INFRASTRUCTURE_FAILED",
                    f"worker exceeded its evaluator-owned resource boundary: "
                    f"{outcome.limit_failure}",
                    responses, t0, outcome.exit_code,
                )
            if outcome.descendants is GroupProbe.SURVIVORS:
                status = "WORKER_PROTOCOL_VIOLATION"
                reason = (
                    f"{reason}; surviving process-group members "
                    f"{sorted(outcome.descendant_pids)} were killed"
                )
            if not outcome.confirmed_empty:
                return done(
                    "INFRASTRUCTURE_FAILED",
                    f"worker containment could not be confirmed after: {reason}",
                    responses, t0, outcome.exit_code,
                )
            return done(
                status, reason, responses, t0,
                exit_code if exit_code is not None else outcome.exit_code,
            )

        deadline = start + wall_seconds
        raw = b""
        fd = process.stdout.fileno()

        def read_exact(count: int, context: str) -> bytes | None:
            """Read exactly `count` bytes; None on timeout, b"" sentinel on EOF."""
            nonlocal raw
            while len(raw) < count:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return None
                ready, _, _ = select.select([fd], [], [], min(0.05, remaining))
                if not ready:
                    continue
                chunk = os.read(fd, count - len(raw))
                if not chunk:
                    return b""  # EOF marker
                account_stdout = getattr(containment, "account_stdout_bytes", None)
                if account_stdout is not None:
                    account_stdout(len(chunk))
                raw += chunk
            out, raw = raw[:count], raw[count:]
            return out

        for i, req in enumerate(expected):
            header = read_exact(RESPONSE_HEADER.size, f"header of response {i}")
            if header is None:
                return finalize("WORKER_TIMEOUT", f"wall time exceeded after {i}/{len(expected)} responses", responses, start)
            if header == b"":
                # stdout closed mid-stream. Classify through the anchored
                # teardown: every wait consumes only the remaining wall budget,
                # and a worker still executing at teardown is a wall-time
                # failure, not an exit-code verdict.
                writer.join(timeout=min(1.0, max(0.0, deadline - time.monotonic())))
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return finalize(
                        "WORKER_TIMEOUT",
                        f"wall budget exhausted at EOF after {i}/{len(expected)} responses",
                        responses, start,
                    )
                outcome = containment.teardown(
                    process, wait_for_exit=True, wait_budget=min(5.0, remaining)
                )
                override = _waited_teardown_override(
                    outcome,
                    context=f"at EOF after {i}/{len(expected)} responses",
                    descendants_reason=(
                        f"worker closed stdout after {i}/{len(expected)} responses with "
                        "surviving process-boundary members"
                    ),
                    alive_reason=(
                        f"worker closed stdout but did not exit after "
                        f"{i}/{len(expected)} responses"
                    ),
                )
                if override is not None:
                    return done(
                        override.status.value,
                        override.reason,
                        responses, start, outcome.exit_code,
                    )
                code = outcome.exit_code
                if code == 0:
                    return done("WORKER_EARLY_EXIT", f"worker exited zero after {i}/{len(expected)} responses", responses, start, code)
                return done("WORKER_ABNORMAL_EXIT", f"worker exited {code} after {i}/{len(expected)} responses", responses, start, code)

            frame_len, version, request_id, status, output_len = RESPONSE_HEADER.unpack(header)
            if version != PROTOCOL_VERSION:
                return finalize("WORKER_PROTOCOL_VIOLATION", f"response version {version} at index {i}", responses, start)
            if frame_len != RESPONSE_HEADER.size + output_len or frame_len > max_output_bytes or output_len > max_output_bytes:
                return finalize(
                    "WORKER_OVERSIZED_FRAME" if frame_len > max_output_bytes or output_len > max_output_bytes else "WORKER_PROTOCOL_VIOLATION",
                    f"frame {frame_len} (output {output_len}) inconsistent or over limit at index {i}",
                    responses, start,
                )
            if total_output_bytes + output_len > aggregate_output_budget:
                return finalize(
                    "WORKER_OVERSIZED_FRAME",
                    "aggregate response output exceeds the protocol limit",
                    responses,
                    start,
                )

            body = read_exact(output_len, f"body of response {i}")
            if body is None:
                return finalize("WORKER_TIMEOUT", f"wall time exceeded reading body of response {i}", responses, start)
            if body == b"" and output_len > 0:
                writer.join(timeout=min(1.0, max(0.0, deadline - time.monotonic())))
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return finalize("WORKER_TIMEOUT", f"wall budget exhausted at truncated response {i}", responses, start)
                outcome = containment.teardown(
                    process, wait_for_exit=True, wait_budget=min(5.0, remaining)
                )
                override = _waited_teardown_override(
                    outcome,
                    context=f"at truncated response {i}",
                    descendants_reason=(
                        f"worker truncated response {i} with surviving "
                        "process-boundary members"
                    ),
                    alive_reason=f"worker truncated response {i} and did not exit",
                )
                if override is not None:
                    return done(
                        override.status.value,
                        override.reason,
                        responses, start, outcome.exit_code,
                    )
                return done("WORKER_INCOMPLETE_STREAM", f"truncated response body at index {i}", responses, start, outcome.exit_code)
            if request_id != req.request_id:
                return finalize("WORKER_RESPONSE_MISMATCH", f"response id {request_id} does not match expected {req.request_id}", responses, start)
            responses.append(OracleResponse(request_id, status, body if output_len > 0 else b""))
            total_output_bytes += output_len
            if i + 1 == untimed_prefix_requests:
                # Warmup and measured preload responses are complete here. The
                # worker already owns measured inputs; only the compact RUN
                # request is released after the evaluator starts the clock.
                begin_measured_interval = getattr(
                    containment, "begin_measured_interval", None
                )
                if begin_measured_interval is not None:
                    try:
                        begin_measured_interval()
                    except (OSError, RuntimeError, ValueError) as exc:
                        return finalize(
                            "INFRASTRUCTURE_FAILED",
                            f"cannot start timed CPU accounting: {exc}",
                            responses,
                            start,
                        )
                measured_start = time.monotonic()
                release_measured_requests.set()
            if (
                timed_response_requests is not None
                and i + 1
                == untimed_prefix_requests + timed_response_requests
            ):
                # The compact run response is the explicit timing endpoint;
                # full result bytes cannot be requested until this instant is
                # captured. The active protocol decides whether that response
                # is a legacy snapshot commitment or a completion count.
                measured_finish = time.monotonic()
                end_measured_interval = getattr(
                    containment, "end_measured_interval", None
                )
                if end_measured_interval is not None:
                    try:
                        end_measured_interval()
                    except (OSError, RuntimeError, ValueError) as exc:
                        return finalize(
                            "INFRASTRUCTURE_FAILED",
                            f"cannot finish timed CPU accounting: {exc}",
                            responses,
                            start,
                        )
                if record_service_window:
                    bind_scored_interval = getattr(
                        containment, "bind_scored_interval", None
                    )
                    if bind_scored_interval is None:
                        return finalize(
                            "INFRASTRUCTURE_FAILED",
                            "service-qualified CPU accounting is unavailable",
                            responses,
                            start,
                        )
                    try:
                        bind_scored_interval(measured_start, measured_finish)
                    except (OSError, RuntimeError, ValueError) as exc:
                        return finalize(
                            "INFRASTRUCTURE_FAILED",
                            f"cannot bind scored CPU interval: {exc}",
                            responses,
                            start,
                        )
                release_suffix_requests.set()

        # All expected responses received. Completion still requires the worker
        # to stop: no unsolicited frames, and a clean exit within a bounded
        # post-response grace period. A worker that keeps running after
        # answering everything, or streams extra frames, is not COMPLETED.
        # Before an on-time worker-main exit is observed, only the protocol's
        # own grace applies. A containment adapter may add accounting-only
        # drain time through _post_response_deadline after that exit exists.
        protocol_grace_deadline = min(
            deadline, time.monotonic() + POST_RESPONSE_GRACE_SECONDS
        )
        while True:
            observed_now = time.monotonic()
            grace_deadline = _post_response_deadline(
                containment,
                wall_deadline=deadline,
                protocol_grace_deadline=protocol_grace_deadline,
                observed_now=observed_now,
            )
            remaining = grace_deadline - observed_now
            if remaining <= 0:
                return finalize(
                    "WORKER_TIMEOUT",
                    "worker did not exit within the post-response grace period",
                    responses,
                    start,
                )
            ready, _, _ = select.select([fd], [], [], min(0.05, remaining))
            if ready:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break  # clean EOF: worker closed stdout
                account_stdout = getattr(containment, "account_stdout_bytes", None)
                if account_stdout is not None:
                    account_stdout(len(chunk))
                return finalize(
                    "WORKER_PROTOCOL_VIOLATION",
                    f"worker wrote {len(chunk)} unsolicited bytes after {len(expected)} responses",
                    responses, start,
                )
            # Cgroup containment only: once the worker main has exited, any
            # boundary member still holding the stream is a descendant that
            # will be killed with the unit; classify the violation while the
            # member is observable. The hook performs its own non-reaping
            # liveness check: poll() here would reap the direct child and
            # destroy the process-group teardown's identity anchor. Seams
            # without the hook keep their exact merged behavior.
            holders = getattr(containment, "stream_holders", None)
            if holders is not None:
                holders_probe, holder_pids = holders(process)
                if holders_probe is GroupProbe.SURVIVORS:
                    return finalize(
                        "WORKER_PROTOCOL_VIOLATION",
                        f"worker left process-boundary members {sorted(holder_pids)} "
                        "holding the response stream after exiting; they were killed",
                        responses, start,
                    )
        writer.join(timeout=min(5.0, max(0.0, grace_deadline - time.monotonic())))
        outcome = containment.teardown(
            process,
            wait_for_exit=True,
            wait_budget=max(0.0, grace_deadline - time.monotonic()),
        )
        override = _waited_teardown_override(
            outcome,
            context="after responding",
            descendants_reason=(
                "worker left surviving process-boundary members "
                f"{sorted(outcome.descendant_pids)} after exiting; they were killed"
            ),
            alive_reason="worker closed stdout but did not exit within the wall limit",
        )
        if override is not None:
            return done(
                override.status.value,
                override.reason,
                responses,
                start,
                outcome.exit_code,
            )
        elapsed = time.monotonic() - start

        try:
            post_sha256 = hashlib.sha256(_read_executable(worker_path)).hexdigest()
        except OSError:
            post_sha256 = ""
        if post_sha256 != worker_sha256:
            return done(
                "INFRASTRUCTURE_FAILED",
                "worker executable changed during measurement",
                responses, start, outcome.exit_code,
            )
        if outcome.exit_code != 0:
            return done(
                "WORKER_ABNORMAL_EXIT",
                f"worker exited {outcome.exit_code} after all responses",
                responses, start, outcome.exit_code,
            )
        return done("COMPLETED", "all expected responses received and worker exited cleanly", responses, start, outcome.exit_code)

    except subprocess.TimeoutExpired:
        return finalize(
            "WORKER_TIMEOUT", "worker did not terminate within the wall limit",
            responses, start,
        )
    except OSError as exc:
        return finalize(
            "INFRASTRUCTURE_FAILED", f"protocol I/O failure: {exc}",
            responses, start,
        )
    finally:
        # Final anchored pass so no return path can leak candidate code; the
        # verdict is already built, so only containment matters here.
        try:
            containment.teardown(process, wait_for_exit=False, wait_budget=0.0)
        except Exception:
            pass
        for pipe in (process.stdin, process.stdout):
            if pipe is not None and not pipe.closed:
                try:
                    # Closing a buffered stdin may flush bytes after the worker
                    # has already exited. Cleanup must not replace the typed
                    # worker verdict with that expected broken-pipe error.
                    pipe.close()
                except (OSError, ValueError):
                    pass
        if not staged_by_seam:
            try:
                os.unlink(private_name)
            except FileNotFoundError:
                pass

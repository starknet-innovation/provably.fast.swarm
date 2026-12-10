"""Containment adapters for oracle-worker execution (internal issue #90).

The default adapter keeps the merged process-group containment: the worker is
a session/group leader, signals are only sent while the unreaped child anchors
the pgid, and descendant detection enumerates group members under that anchor.
A descendant that calls ``setsid()`` escapes it: a documented limitation.

The cgroup adapter closes that vector by reusing the merged Linux
systemd/cgroup-v2 supervisor: the worker runs inside a transient unit whose
``KillMode=control-group`` boundary is the cgroup itself, so a ``setsid()``
descendant remains inside the boundary, remains visible through
``cgroup.procs``, and is killed with the unit. Survivor detection, teardown,
and evidence all address the unit and cgroup, never a recyclable pid or
pgid. No network-isolation claim is made here: the boundary is process
containment only, under the merged supervisor's profile.

Both adapters expose the same seam consumed by
``pvfast_lab.oracle_worker.run_oracle_worker`` (launch / stdout accounting /
teardown / evidence), so the framing protocol, fresh-input policy, mirrored
order, and protocol classifications are unchanged. The cgroup adapter can
add containment-specific resource or accounting failures when its
evaluator-owned limits are crossed or unavailable.

Fail-closed rules: constructing the cgroup adapter on an unsupported host
(non-Linux, non-root, no cgroup v2, no systemd, missing workspace mount)
raises ``ContainmentError``; callers map that to a typed infrastructure
failure. There is no silent fallback to process-group containment: the mode
is either the explicitly requested cgroup boundary or the explicitly
non-contained process-group boundary with its limitation recorded in
evidence.
"""
from __future__ import annotations

import math
import os
import platform
import re
import shutil
import stat
import subprocess
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Callable, Sequence

from . import hardware_counters
from .oracle_worker import (
    ABSOLUTE_MAX_TOTAL_OUTPUT_BYTES,
    MAX_TOTAL_OUTPUT_BYTES,
    POST_RESPONSE_GRACE_SECONDS,
    GroupProbe,
    TeardownOutcome,
)
from .supervision import (
    FIXED_ENVIRONMENT,
    TERMINAL_HOLD_SECONDS,
    SupervisorError,
    _cleanup_unit,
    _cgroup_facts,
    _clean_supervised_environment,
    _kill_unit,
    _prepare_private_tmp,
    _cleanup_private_tmp,
    _resolve_cgroup_path,
    _resource_limit_status,
    _show_properties,
    _verify_workspace_volume,
    build_systemd_run_argv,
    make_supervisor_profile,
    prepare_supervised_workspace,
    supervisor_executable_identity,
    supervisor_profile_digest,
    validate_supervisor_profile,
)

CONTAINMENT_PROCESS_GROUP = "process-group"
CONTAINMENT_CGROUP_SUPERVISED = "cgroup-supervised"
DEFAULT_ORACLE_CPU_SLOTS = 8
DEFAULT_ORACLE_WORKER_MEMORY_BYTES = 2 * 1024 * 1024 * 1024


def _full_cpu_budget(
    wall_seconds: int, cpu_affinity: Sequence[int], quota_headroom_slots: int = 0
) -> int:
    """Return a whole-core budget for the complete supervised wall window."""
    if type(quota_headroom_slots) is not int or quota_headroom_slots not in (0, 1):
        raise ContainmentError("unsupported oracle CPU quota headroom")
    slots = len(cpu_affinity) or DEFAULT_ORACLE_CPU_SLOTS
    return wall_seconds * (slots + quota_headroom_slots)


ORACLE_CONTAINMENT_MODE_ENV = "PVFAST_ORACLE_CONTAINMENT"
ORACLE_CONTAINMENT_WORKSPACE_ENV = "PVFAST_ORACLE_CONTAINMENT_WORKSPACE"

# The framed protocol reads responses far larger than the supervisor's
# default per-stream ceilings, so the profile bound must cover the full
# declared frame budget plus headroom; stderr is discarded by the protocol.
DEFAULT_MAX_OUTPUT_BYTES = MAX_TOTAL_OUTPUT_BYTES

LAUNCHER_ENVIRONMENT = {
    "LANG": "C",
    "LC_ALL": "C",
    "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
}


class ContainmentError(RuntimeError):
    """Raised when the requested containment boundary cannot be established."""


# The run profile is advisory, never part of a decision, a limit or the containment evidence. A
# worker may mark where each of its phases starts with a stderr line `pvfast-phase NAME`; the
# drain stamps the line with the evaluator's monotonic clock as it arrives, and marker lines are
# the only stderr content kept. The sampler reads the cgroup's memory.current as the run goes.
PHASE_MARKER = re.compile(rb"pvfast-phase ([a-z][a-z0-9_]{0,31})")
MAX_PHASE_MARKERS = 32
# The smallest stdout or stderr ceiling a supervisor profile accepts.
MIN_STREAM_BYTES = 4096
MEMORY_SAMPLE_SECONDS = 0.05
MAX_MEMORY_SAMPLES = 4096
_MARKER_LINE_BYTES = 64


def _stamp_phase_markers(
    pending: bytes, arrived: float, markers: list[tuple[str, float]]
) -> bytes:
    """Stamp each complete marker line in ``pending``; return its unfinished last line, or a
    byte no marker holds once that line is too long to be one."""
    *lines, tail = pending.split(b"\n")
    for line in lines:
        match = PHASE_MARKER.fullmatch(line)
        if match and len(markers) < MAX_PHASE_MARKERS:
            markers.append((match.group(1).decode("ascii"), arrived))
    return tail if len(tail) <= _MARKER_LINE_BYTES else b"\xff"


def _worker_exit_status(
    terminal: dict[str, str] | None, launcher_exit_code: int | None
) -> tuple[int | None, bool]:
    """Recover worker status without treating launcher uncertainty as fact."""
    if (
        terminal is not None
        and terminal.get("ExecMainCode") == "1"
        and str(terminal.get("ExecMainStatus", "")).isdigit()
    ):
        return int(terminal["ExecMainStatus"]), True
    if terminal is not None and terminal.get("Result") in ("oom-kill", "signal"):
        return launcher_exit_code, True
    return launcher_exit_code, launcher_exit_code == 0


class CgroupSupervisedSeam:
    """Launch oracle workers inside a supervisor-owned transient systemd unit.

    All containment operations address the unit and its cgroup, never a bare
    pid or pgid: the cgroup id cannot be recycled while the unit exists, so
    there is no anchor/recycling race by construction. Survivor detection
    reads a continuous ``cgroup.procs`` sampler that records diagnostic member
    history; teardown kills the unit (``KillMode=control-group`` covers
    every member, including ``setsid()`` descendants) and verifies unit and
    cgroup absence.
    """

    kind = CONTAINMENT_CGROUP_SUPERVISED
    claimed = True
    handles_staging = True
    timing_boundary = "EVALUATOR_START_THROUGH_WORKER_MAIN_EXIT_INCLUDING_IPC"
    # The supervisor's terminal accounting holds the unit (and therefore the
    # piped stdout) open for TERMINAL_HOLD_SECONDS after the worker exits;
    # the drain grace must cover that hold plus the protocol's own grace.
    post_response_grace_seconds = (
        TERMINAL_HOLD_SECONDS + POST_RESPONSE_GRACE_SECONDS + 2.0
    )

    def __init__(
        self,
        workspace_root: Path,
        *,
        wall_seconds: float,
        max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
        memory_bytes: int = 2 * 1024 * 1024 * 1024,
        pids_max: int = 64,
        stdout_bytes: int | None = None,
        stderr_bytes: int | None = None,
        environment_allowlist: Sequence[str] = (),
        cpu_affinity: Sequence[int] = (),
        quota_headroom_slots: int = 0,
        read_only_input: Path | None = None,
        read_only_runtime_files: Sequence[Path] = (),
        count_hardware: bool = False,
    ) -> None:
        if platform.system() != "Linux":
            raise ContainmentError(
                "cgroup-supervised oracle containment requires Linux"
            )
        if os.geteuid() != 0:
            raise ContainmentError(
                "cgroup-supervised oracle containment must run as root"
            )
        if not Path("/sys/fs/cgroup/cgroup.controllers").is_file():
            raise ContainmentError("cgroup v2 is unavailable")
        if not Path("/run/systemd/system").is_dir():
            raise ContainmentError("systemd system manager is unavailable")
        try:
            normalized_affinity = tuple(sorted(set(cpu_affinity)))
            if (
                tuple(cpu_affinity) != normalized_affinity
                or any(type(cpu) is not int or cpu < 0 for cpu in cpu_affinity)
                or not set(normalized_affinity).issubset(os.sched_getaffinity(0))
            ):
                raise ContainmentError(
                    "oracle CPU affinity must be a sorted unique subset of the host affinity"
                )
            if quota_headroom_slots and not normalized_affinity:
                raise ContainmentError("CPU quota headroom requires explicit affinity")
            profile_wall_seconds = max(1, int(wall_seconds) + 5)
            self._profile_parameters = {
                "wall_seconds": profile_wall_seconds,
                "aggregate_cpu_seconds": _full_cpu_budget(
                    profile_wall_seconds, normalized_affinity, quota_headroom_slots
                ),
                "memory_bytes": memory_bytes,
                "pids_max": pids_max,
                "workspace_bytes": 512 * 1024 * 1024,
                "workspace_inodes": 4096,
                "environment_allowlist": environment_allowlist,
            }
            self._cpu_affinity = normalized_affinity
            self._read_only_input = read_only_input
            self._read_only_runtime_files = tuple(read_only_runtime_files)
            # ``max_output_bytes`` preserves the legacy initial profile and
            # stderr allowance. The exact stdout requirement is unknown until
            # run_oracle_worker supplies the request-derived payload and header
            # counts before staging. That configuration may resize stdout,
            # while this independent complete-wire ceiling remains the
            # fail-closed bound.
            self._protocol_wire_ceiling_bytes = ABSOLUTE_MAX_TOTAL_OUTPUT_BYTES
            self._stdout_bytes_override = stdout_bytes
            self._stderr_bytes = (
                stderr_bytes if stderr_bytes is not None else max_output_bytes // 2
            )
            profile = self._profile_for_stream_budgets(
                stdout_bytes=(
                    stdout_bytes if stdout_bytes is not None else max_output_bytes
                ),
                stderr_bytes=self._stderr_bytes,
            )
            tools = supervisor_executable_identity()
            if tools != profile["launcher_identity"]:
                raise ContainmentError(
                    "supervisor launcher identity does not match the profile"
                )
            volume = _verify_workspace_volume(Path(workspace_root), profile)
            unit_suffix = uuid.uuid4().hex[:12]
            self.unit_name = f"pvfast-oracle-worker-{unit_suffix}"
            self.unit_dir = Path(workspace_root) / f"oracle-{unit_suffix}"
        except (OSError, SupervisorError) as exc:
            raise ContainmentError(
                f"cgroup-supervised oracle containment is unavailable: {exc}"
            ) from exc
        self._profile = profile
        self._profile_digest = supervisor_profile_digest(profile)
        self._volume = volume
        self._workspace_root = Path(workspace_root)
        self._ownership: dict[str, int] | None = None
        self._tools = tools
        self._private_tmp: Path | None = None
        self._intended_private_tmp: Path | None = None
        self._cgroup_path: Path | None = None
        self._accounting_started = False
        self._terminal: dict[str, str] | None = None
        self._cgroup_terminal_facts: dict[str, Any] | None = None
        self._timed_cpu_start: dict[str, int] | None = None
        self._timed_cgroup_fd: int | None = None
        self._timed_cpu_accounting: dict[str, Any] | None = None
        self._cleanup_verified = False
        self._workspace_removed = False
        self._launch_established = False
        self._worker_path: Path | None = None
        self._diagnostic: str | None = None
        self._holders_checked_at: float | None = None
        self._holders_cache: tuple[GroupProbe, set[int]] = (GroupProbe.EMPTY, set())
        self._stdout_bytes_seen = 0
        self._stdout_exceeded = False
        self._stdout_termination_requested = False
        self._stderr_state: str = "NOT_STARTED"
        self._stderr_bytes_seen = 0
        self._stderr_exceeded = False
        self._stderr_termination_requested = False
        self._stderr_thread: threading.Thread | None = None
        self._stderr_handle: Any = None
        self._stderr_diagnostic: str | None = None
        self._phase_markers: list[tuple[str, float]] = []
        self._memory_samples: list[tuple[float, int]] = []
        self._cpu_samples: list[tuple[float, int, int]] = []
        # Hardware event counts for the run profile, when the caller asks for them.
        self._count_hardware = count_hardware
        self._hardware_counting: hardware_counters.Counting | None = None
        self._hardware_counts: dict[str, Any] | None = None
        self._terminal_accounting_error: str | None = None
        self._terminal_workspace: tuple[int, int, bool] | None = None
        self._terminal_snapshot_at: float | None = None
        self._sampler_stop: threading.Event | None = None
        self._sampler_thread: threading.Thread | None = None
        self._members_first_seen: dict[int, float] = {}
        self._members_ppid: dict[int, int | None] = {}
        self._members_lock = threading.Lock()
        self._main_pid: int | None = None
        self._main_exit_time: float | None = None
        self._main_start_time: float | None = None
        self._cgroup_procs_path: Path | None = None

    def _profile_for_stream_budgets(
        self, *, stdout_bytes: int, stderr_bytes: int
    ) -> dict[str, Any]:
        """Build and validate a profile with independent stream ceilings."""
        if stdout_bytes < MIN_STREAM_BYTES or stderr_bytes < MIN_STREAM_BYTES:
            raise SupervisorError("oracle stream ceilings must be at least 4096 bytes")
        coordination_budget = stdout_bytes + stderr_bytes
        profile = make_supervisor_profile(
            max_output_bytes=coordination_budget,
            **self._profile_parameters,
        )
        profile["network_policy"] = "NO_NETWORK"
        profile["stdout_bytes"] = stdout_bytes
        profile["stderr_bytes"] = stderr_bytes
        return validate_supervisor_profile(
            profile,
            wall_seconds=self._profile_parameters["wall_seconds"],
            max_output_bytes=coordination_budget,
        )

    def configure_protocol_stdout(
        self,
        *,
        response_count: int,
        aggregate_payload_bytes: int,
        response_header_bytes: int,
    ) -> None:
        """Bind cgroup stdout capacity to the protocol's complete wire budget."""
        if self._launch_established or self._ownership is not None:
            raise ContainmentError("protocol stdout must be configured before staging")
        if response_count < 0 or aggregate_payload_bytes < 0 or response_header_bytes < 0:
            raise ContainmentError("protocol stdout dimensions cannot be negative")
        required_stdout_bytes = (
            aggregate_payload_bytes + response_count * response_header_bytes
        )
        if required_stdout_bytes > self._protocol_wire_ceiling_bytes:
            raise ContainmentError(
                "protocol wire budget exceeds the containment ceiling"
            )
        if (
            self._stdout_bytes_override is not None
            and self._stdout_bytes_override < required_stdout_bytes
        ):
            raise ContainmentError(
                "configured stdout ceiling is below the protocol wire budget"
            )
        # A protocol whose whole wire budget is under the profile's floor (a few small
        # responses) gets the floor: the budget bounds the stream, the floor only the profile.
        stdout_bytes = (
            self._stdout_bytes_override
            if self._stdout_bytes_override is not None
            else max(required_stdout_bytes, MIN_STREAM_BYTES)
        )
        self._profile = self._profile_for_stream_budgets(
            stdout_bytes=stdout_bytes,
            stderr_bytes=self._stderr_bytes,
        )
        self._profile_digest = supervisor_profile_digest(self._profile)

    # -- staging -----------------------------------------------------------

    def stage_executable(self, worker_bytes: bytes) -> str:
        """Stage the hashed worker bytes inside the supervised workspace.

        The unit's filesystem view is the workspace (ReadWritePaths) plus a
        private tmpfs; the system temp directory is not visible inside the
        unit, so the private executable copy must live here. Same bytes, same
        digest: the executed artifact is exactly what the parent hashed.
        """
        try:
            if self._ownership is None:
                self.unit_dir.mkdir(mode=0o700)
                self._ownership = prepare_supervised_workspace(
                    self.unit_dir,
                    workspace_root=self._workspace_root,
                    profile=self._profile,
                )
                # Record the intended path before creation begins: if
                # _prepare_private_tmp fails halfway (mkdir or chown), the
                # assignment below never runs and cleanup_unlaunched must
                # still be able to remove the half-created directory.
                self._intended_private_tmp = (
                    self._workspace_root.resolve(strict=True)
                    / f".pvfast-tmp-{self.unit_name}"
                )
                self._private_tmp = _prepare_private_tmp(
                    workspace_root=self._workspace_root,
                    unit_name=self.unit_name,
                    profile=self._profile,
                )
            target = self.unit_dir / "oracle-worker"
            descriptor = os.open(
                target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o500
            )
            with os.fdopen(descriptor, "wb", closefd=True) as handle:
                handle.write(worker_bytes)
                handle.flush()
                os.fsync(handle.fileno())
            uid = self._ownership["runtime_uid"]
            gid = self._ownership["runtime_gid"]
            os.chown(target, uid, gid, follow_symlinks=False)
        except BaseException:
            self.cleanup_unlaunched()
            raise
        self._worker_path = target
        return str(target)

    def cleanup_unlaunched(self) -> None:
        """Remove staging created before a launcher could be established.

        The private tmp is addressed by its intended path when creation may
        have failed halfway: a half-created ``.pvfast-tmp-*`` directory (mkdir
        or chown failure) would otherwise survive staging failure because the
        assignment in ``stage_executable`` never ran.
        """
        # Once Popen has established a transient unit, only verified unit
        # absence permits removal of the workspace underneath it.
        if getattr(self, "_launch_established", False) and not self._cleanup_verified:
            return
        private_tmp = self._private_tmp
        if private_tmp is None:
            intended = getattr(self, "_intended_private_tmp", None)
            if intended is not None and (intended.exists() or intended.is_symlink()):
                private_tmp = intended
        if private_tmp is not None:
            _cleanup_private_tmp(private_tmp)
        _remove_tree(self.unit_dir)

    def _cleanup_workspace(self) -> bool:
        """Remove both staging boundaries once, without short-circuit leaks."""
        if self._workspace_removed:
            return True
        private_tmp_removed = _cleanup_private_tmp(self._private_tmp)
        unit_dir_removed = _remove_tree(self.unit_dir)
        self._workspace_removed = private_tmp_removed and unit_dir_removed
        return self._workspace_removed

    def _cleanup_workspace_after_unit(self) -> bool:
        """Remove staging after verified unit absence and retain failure state."""
        if self._cleanup_workspace():
            return True
        self._diagnostic = "supervised workspace cleanup was incomplete"
        return False

    # -- launch ------------------------------------------------------------

    def launch(
        self, argv: Sequence[str], *, env: dict[str, str]
    ) -> subprocess.Popen:
        """Launch the staged worker inside the transient unit.

        ``--pipe --wait`` forwards the framing protocol through systemd-run:
        the parent speaks framed stdin/stdout with the unit's main process,
        and the launcher's exit status is the service's exit status.
        """
        if self._worker_path is None or [str(self._worker_path)] != list(argv):
            raise ContainmentError(
                "cgroup containment refuses to launch an unstaged worker argv"
            )
        if self._private_tmp is None:
            raise ContainmentError("cgroup containment staging is incomplete")
        try:
            systemd_argv = build_systemd_run_argv(
                unit_name=self.unit_name,
                argv=list(argv),
                cwd=self.unit_dir,
                private_tmp=self._private_tmp,
                profile=self._profile,
                wall_seconds=self._profile["wall_seconds"],
                environment=_clean_supervised_environment(self._profile),
                cpu_affinity=self._cpu_affinity,
                read_only_input=getattr(self, "_read_only_input", None),
                read_only_runtime_files=getattr(self, "_read_only_runtime_files", ()),
            )
        except (OSError, SupervisorError, subprocess.SubprocessError) as exc:
            raise ContainmentError(f"cannot construct supervised launch: {exc}") from exc
        process = subprocess.Popen(
            systemd_argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            # stderr is not protocol evidence, but it is still accounted: a
            # bounded drain counts every byte and a ceiling breach fails the
            # attempt closed instead of letting output flow unbounded.
            stderr=subprocess.PIPE,
            start_new_session=True,
            env=dict(LAUNCHER_ENVIRONMENT),
        )
        self._launch_established = True
        try:
            assert process.stderr is not None
            self._stderr_handle = process.stderr
            self._stderr_state = "RUNNING"
            stderr_reader = threading.Thread(
                target=self._drain_stderr, args=(process.stderr,), daemon=True
            )
            self._stderr_thread = stderr_reader
            stderr_reader.start()
            # Bind the cgroup identity while the unit is young, mirroring the
            # supervisor's bounded accounting-start window: a worker that exits
            # before the boundary is observable must not be confirmable.
            pin_deadline = time.monotonic() + 1.5
            while time.monotonic() < pin_deadline:
                try:
                    self._unit_cgroup(required=False)
                except (OSError, SupervisorError, subprocess.SubprocessError):
                    pass
                if self._cgroup_path is not None:
                    break
                if process.poll() is not None:
                    break
                time.sleep(0.05)
            if self._count_hardware and self._cgroup_path is not None:
                self._hardware_counting = hardware_counters.start(
                    self._cgroup_path, self._cpu_affinity or os.sched_getaffinity(0))
            self._start_member_sampler(process)
        except BaseException:
            # Popen established a live containment boundary. A later thread or
            # sampler setup failure must tear down that boundary here; the
            # caller cannot safely treat it as an unlaunched staging failure.
            if (
                self._stderr_thread is not None
                and self._stderr_thread.ident is None
            ):
                self._stderr_thread = None
                self._stderr_state = "READ_FAILED"
                self._stderr_diagnostic = "stderr drain did not start"
            sampler_thread = getattr(self, "_sampler_thread", None)
            if sampler_thread is not None and sampler_thread.ident is None:
                self._sampler_thread = None
            try:
                self.teardown(process, wait_for_exit=False, wait_budget=0.0)
            except BaseException:
                pass
            if not self._cleanup_verified:
                try:
                    self._cleanup_verified = _cleanup_unit(
                        self.unit_name, self._cgroup_path
                    )
                finally:
                    try:
                        process.wait(timeout=10)
                    except (OSError, subprocess.SubprocessError):
                        pass
            if self._cleanup_verified:
                try:
                    self._cleanup_workspace()
                except BaseException:
                    pass
            raise
        return process

    def measured_wall_seconds(self, started_at: float, observed_finish: float) -> float:
        """End successful timing at worker-main exit, before ExecStopPost."""
        endpoint = getattr(self, "_main_exit_time", None)
        if endpoint is None:
            raise ContainmentError("worker-main timing endpoint was not observed")
        if endpoint < started_at or endpoint > observed_finish:
            raise ContainmentError("worker-main timing endpoint is inconsistent")
        return endpoint - started_at

    def worker_main_exit_time(self) -> float | None:
        """The evaluator-observed main exit used to bound accounting-only drain."""
        return getattr(self, "_main_exit_time", None)

    def worker_main_lifetime_seconds(self, started_at: float) -> float | None:
        """The worker process's own run: systemd's main start through main exit.

        Launch (systemd-run and unit creation) comes before the start timestamp and the
        terminal hold after the exit, so neither is in it.
        """
        start = getattr(self, "_main_start_time", None)
        endpoint = getattr(self, "_main_exit_time", None)
        if start is None or endpoint is None or not started_at <= start <= endpoint:
            return None
        return endpoint - start

    @staticmethod
    def _cpu_accounting_snapshot(facts: dict[str, Any]) -> dict[str, int]:
        names = (
            "cpu_usage_usec",
            "cpu_nr_periods",
            "cpu_nr_throttled",
            "cpu_throttled_usec",
        )
        snapshot = {name: facts.get(name) for name in names}
        if any(type(value) is not int or value < 0 for value in snapshot.values()):
            raise SupervisorError("cgroup timed CPU accounting is incomplete")
        return snapshot

    def begin_measured_interval(self) -> None:
        """Snapshot trusted CPU counters before releasing the timed command."""
        if self._timed_cpu_start is not None or self._timed_cpu_accounting is not None:
            raise ContainmentError("timed CPU accounting already started")
        cgroup = self._unit_cgroup(required=True)
        assert cgroup is not None
        self._timed_cgroup_path = cgroup
        fd = os.open(cgroup, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        self._timed_cgroup_fd = fd
        try:
            identity = os.fstat(fd)
            if not stat.S_ISDIR(identity.st_mode):
                raise SupervisorError("timed cgroup is not a directory")
            self._timed_cgroup_identity = (identity.st_dev, identity.st_ino)
            if self._timed_cgroup_inode(cgroup) != self._timed_cgroup_identity:
                raise SupervisorError("timed cgroup identity changed")
            before = time.monotonic()
            self._timed_cpu_start = self._timed_cpu_snapshot(fd)
            after = time.monotonic()
            self._timed_cpu_start_sample = (before, after)
        except BaseException:
            self._close_timed_cgroup_fd()
            raise

    def end_measured_interval(self) -> None:
        """Retain exact cgroup CPU and throttling deltas for the timed command."""
        if self._timed_cpu_start is None or self._timed_cpu_accounting is not None:
            raise ContainmentError("timed CPU accounting has no active interval")
        # Timed-counter invariant: reuse the already bound cgroup inode here.
        # Re-resolving the unit through systemctl after the score clock adds
        # milliseconds of unscored CPU-service uncertainty to short windows.
        fd = self._timed_cgroup_fd
        if fd is None:
            raise SupervisorError("timed cgroup descriptor is unavailable")
        try:
            if self._timed_cgroup_inode(self._timed_cgroup_path) != self._timed_cgroup_identity:
                raise SupervisorError("timed cgroup identity changed")
            before = time.monotonic()
            end = self._timed_cpu_snapshot(fd)
            after = time.monotonic()
            identity = os.fstat(fd)
            if (identity.st_dev, identity.st_ino) != self._timed_cgroup_identity or (
                self._timed_cgroup_inode(self._timed_cgroup_path) != self._timed_cgroup_identity
            ):
                raise SupervisorError("timed cgroup identity changed")
        finally:
            self._close_timed_cgroup_fd()
        self._timed_cpu_end_sample = (before, after)
        delta = {
            name: end[name] - self._timed_cpu_start[name]
            for name in self._timed_cpu_start
        }
        if any(value < 0 for value in delta.values()):
            raise ContainmentError("timed CPU accounting counters moved backwards")
        self._timed_cpu_accounting = {
            "start": self._timed_cpu_start,
            "end": end,
            "delta": delta,
        }

    @staticmethod
    def _timed_cgroup_inode(cgroup: Path) -> tuple[int, int]:
        identity = os.stat(cgroup, follow_symlinks=False)
        if not stat.S_ISDIR(identity.st_mode):
            raise SupervisorError("timed cgroup is not a directory")
        return identity.st_dev, identity.st_ino

    def _close_timed_cgroup_fd(self) -> None:
        fd = getattr(self, "_timed_cgroup_fd", None)
        self._timed_cgroup_fd = None
        if fd is not None:
            os.close(fd)

    @classmethod
    def _timed_cpu_snapshot(cls, cgroup_fd: int) -> dict[str, int]:
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
        stat_fd = os.open("cpu.stat", flags, dir_fd=cgroup_fd)
        with os.fdopen(stat_fd, "r", encoding="ascii") as handle:
            lines = handle.read(4097)
        if len(lines) > 4096:
            raise SupervisorError("cgroup timed CPU accounting is oversized")
        values: dict[str, int] = {}
        for line in lines.splitlines():
            fields = line.split()
            if len(fields) != 2 or not fields[1].isdigit() or fields[0] in values:
                raise SupervisorError("invalid timed cgroup CPU accounting")
            values[fields[0]] = int(fields[1])
        return cls._cpu_accounting_snapshot({
            "cpu_usage_usec": values.get("usage_usec"),
            "cpu_nr_periods": values.get("nr_periods"),
            "cpu_nr_throttled": values.get("nr_throttled"),
            "cpu_throttled_usec": values.get("throttled_usec"),
        })

    def bind_scored_interval(self, started_at: float, finished_at: float) -> None:
        """Bound CPU service inside the score clock despite counter-read latency."""
        if self._timed_cpu_accounting is None:
            raise ContainmentError("timed CPU counters are unavailable")
        start_before, start_after = self._timed_cpu_start_sample
        end_before, end_after = self._timed_cpu_end_sample
        if not all(
            math.isfinite(value)
            for value in (
                start_before, start_after, started_at, finished_at,
                end_before, end_after,
            )
        ) or not (
            start_before <= start_after <= started_at < finished_at
            <= end_before <= end_after
        ):
            raise ContainmentError("timed CPU and scored intervals are inconsistent")
        self._timed_cpu_accounting["service_window"] = {
            "counter_start_before_monotonic": start_before,
            "counter_start_after_monotonic": start_after,
            "scored_start_monotonic": started_at,
            "scored_end_monotonic": finished_at,
            "counter_end_before_monotonic": end_before,
            "counter_end_after_monotonic": end_after,
        }

    def account_stdout_bytes(self, count: int) -> None:
        """Count protocol stdout under the bound supervisor profile.

        The protocol reader is the only consumer of this pipe, so it reports
        each byte exactly once. Crossing the evaluator-owned ceiling requests
        immediate unit termination and is retained as a resource failure.
        """
        if count < 0:
            self._terminal_accounting_error = "negative stdout accounting increment"
            return
        self._stdout_bytes_seen += count
        if (
            self._stdout_bytes_seen > self._profile["stdout_bytes"]
            and not self._stdout_termination_requested
        ):
            self._stdout_exceeded = True
            self._stdout_termination_requested = True
            try:
                _kill_unit(self.unit_name)
            except (OSError, SupervisorError, subprocess.SubprocessError) as exc:
                self._terminal_accounting_error = str(exc)[:200]

    def _stderr_read(self, handle: Any) -> bytes:
        """One bounded stderr chunk; an indirection point for fault tests."""
        return os.read(handle.fileno(), 65536)

    def _drain_stderr(self, handle: Any) -> None:
        """Count stderr bytes, keeping only stamped phase markers.

        The drain terminates only on EOF (COMPLETE) or a read failure
        (READ_FAILED); anything else leaves the state RUNNING, which teardown
        classifies as accounting-unavailable. Other contents are never
        stored: only the byte count, the state, a bounded diagnostic and at
        most MAX_PHASE_MARKERS marker names with their arrival times survive.
        """
        markers: list[tuple[str, float]] = []
        self._phase_markers = markers
        pending = b""
        try:
            while True:
                chunk = self._stderr_read(handle)
                arrived = time.monotonic()
                if not chunk:
                    self._stderr_state = "COMPLETE"
                    return
                self._stderr_bytes_seen += len(chunk)
                if (
                    self._stderr_bytes_seen > self._stderr_bytes
                    and not self._stderr_termination_requested
                ):
                    self._stderr_exceeded = True
                    self._stderr_termination_requested = True
                    _kill_unit(self.unit_name)
                pending = _stamp_phase_markers(pending + chunk, arrived, markers)
        except OSError as exc:
            self._stderr_state = "READ_FAILED"
            self._stderr_diagnostic = str(exc)[:200]

    def _finalize_stderr_drain(self, deadline_seconds: float = 3.0) -> None:
        """Deterministically settle the drain after the unit is terminated.

        Called only after _kill_unit and the launcher reap: by then every
        write end of the pipe is gone, so EOF is prompt. A drain that is
        still running, or that failed to read, is an accounting failure:
        an incomplete count can never certify a completed attempt.
        """
        if self._stderr_thread is None:
            return
        self._stderr_thread.join(timeout=deadline_seconds)
        if self._stderr_thread.is_alive():
            # Best effort unblock; the state stays non-terminal either way.
            try:
                self._stderr_handle.close()
            except OSError:
                pass
            self._stderr_thread.join(timeout=1.0)
            if self._stderr_state != "READ_FAILED":
                self._stderr_state = "RUNNING"
                self._stderr_diagnostic = "stderr drain did not finish"

    def _limit_failure(self) -> str | None:
        """Evaluator-owned accounting boundaries, all fail closed.

        stderr is counted byte-for-byte under the profile ceiling, and only a
        completed EOF drain may establish the final count; a running or
        failed drain is accounting-unavailable. cgroup terminal facts
        classify CPU/memory/PID breaches through the merged supervisor's own
        limit logic; a read failure after accounting started is an explicit
        accounting error, never silent. The per-attempt workspace (the unit
        directory plus its private tmp, never the shared mount) is checked
        against the profile at teardown. Any breach or accounting gap is
        infrastructure, never a candidate rejection, with one exception:
        proof supervision charges a completed STDERR_LIMIT count to the proof
        worker, since every one of those bytes is the worker's own.
        """
        if self._terminal_accounting_error is not None:
            return "ACCOUNTING_FAILED"
        if self._stdout_exceeded:
            return "STDOUT_LIMIT"
        if self._stderr_state == "READ_FAILED" or (
            self._stderr_state == "RUNNING" and self._stderr_thread is not None
        ):
            return "ACCOUNTING_FAILED"
        if self._stderr_exceeded:
            return "STDERR_LIMIT"
        if self._terminal is not None and self._terminal.get("Result") == "oom-kill":
            return "MEMORY_LIMIT"
        if self._accounting_started and self._cgroup_terminal_facts is None:
            return "ACCOUNTING_FAILED"
        if self._cgroup_terminal_facts is not None:
            try:
                status = _resource_limit_status(
                    self._cgroup_terminal_facts, self._profile
                )
            except SupervisorError:
                return "ACCOUNTING_FAILED"
            if status is not None:
                return status.value
        if self._terminal_workspace is None:
            return "ACCOUNTING_FAILED"
        if self._terminal_workspace[2]:
            return "WORKSPACE_LIMIT"
        return None

    @staticmethod
    def _directory_usage(path: Path) -> tuple[int, int]:
        """Bytes and inodes under one directory, by walk, never statvfs.

        statvfs reports the whole mount, which sibling units share; only a
        walk of this attempt's own directories bounds this attempt's
        accounting. Symlink targets are never followed; special files fail
        closed (the supervisor's own rule).
        """
        used_bytes = 0
        used_inodes = 0
        for root, directories, files in os.walk(path, followlinks=False):
            for name in directories + files:
                entry = Path(root) / name
                metadata = entry.lstat()
                import stat as stat_module

                if not (
                    stat_module.S_ISDIR(metadata.st_mode)
                    or stat_module.S_ISREG(metadata.st_mode)
                ):
                    raise SupervisorError(
                        "workspace accounting hit an unsupported special file"
                    )
                used_bytes += metadata.st_blocks * 512
                used_inodes += 1
        return used_bytes, used_inodes

    def _per_attempt_workspace(self) -> tuple[int, int, bool]:
        """Usage of this attempt's dedicated accounting boundary only.

        The unit directory (ReadWritePaths/cwd) and its private tmp are
        created per launch and cannot contain another unit's bytes; the
        shared workspace mount is deliberately excluded so concurrent or
        unrelated units cannot contaminate this attempt's accounting.
        """
        used_bytes = 0
        used_inodes = 0
        for boundary in (self.unit_dir, self._private_tmp):
            part_bytes, part_inodes = self._directory_usage(boundary)
            used_bytes += part_bytes
            used_inodes += part_inodes
        exceeded = (
            used_bytes > self._profile["workspace_bytes"]
            or used_inodes > self._profile["workspace_inodes"]
        )
        return used_bytes, used_inodes, exceeded

    # -- member observation ------------------------------------------------

    def _start_member_sampler(self, process: subprocess.Popen) -> None:
        """Sample cgroup.procs continuously for the worker's whole lifetime.

        The sampler records the members it observes; it is a high-frequency
        witness, not a kernel audit log. Deterministic descendant
        classification comes from the observation window: every member that
        first appears while the worker main is still executing is a worker
        descendant; the boundary's own ExecStopPost appears only after the
        main exits, so it is excluded by construction. A descendant cannot
        hide while it lives, because it holds the response stream open.
        """
        self._sampler_stop = threading.Event()
        self._memory_samples = []
        self._cpu_samples = []

        def sample() -> None:
            next_terminal_probe = time.monotonic()
            next_memory_sample, memory_interval = next_terminal_probe, MEMORY_SAMPLE_SECONDS
            while self._sampler_stop is not None and not self._sampler_stop.is_set():
                now = time.monotonic()
                if now >= next_memory_sample and self._cgroup_path is not None:
                    if self._count_hardware:
                        self._sample_cpu(now)
                    memory_interval = self._sample_memory(now, memory_interval)
                    next_memory_sample = now + memory_interval
                path = self._cgroup_procs_path or (
                    (self._cgroup_path / "cgroup.procs")
                    if self._cgroup_path is not None
                    else None
                )
                if path is not None:
                    try:
                        procs = path.read_text(encoding="ascii")
                        seen = {
                            int(value)
                            for value in procs.split()
                            if value.strip().isdigit()
                        }
                        if self._cgroup_procs_path is None and seen:
                            self._cgroup_procs_path = path
                        with self._members_lock:
                            for pid in seen:
                                if pid not in self._members_first_seen:
                                    self._members_first_seen[pid] = now
                                    self._members_ppid[pid] = self._proc_ppid(pid)
                    except (OSError, ValueError):
                        pass
                # Terminal snapshots: the worker's ExecMain* status and the
                # cgroup's terminal facts are only readable while the unit is
                # in its stop-post hold; a window teardown usually arrives
                # after. Continue refreshing throughout that window: a first
                # main-exit snapshot is authoritative for timing, but resource
                # counters may still increase while descendants are stopped.
                # Read errors here are retried; the teardown path performs one
                # final fail-closed refresh before cleanup.
                if now >= next_terminal_probe:
                    next_terminal_probe = now + 0.05
                    self._refresh_terminal_accounting(now, fail_on_error=False)
                self._sampler_stop.wait(0.005)

        self._sampler_thread = threading.Thread(target=sample, daemon=True)
        self._sampler_thread.start()

    def _sample_memory(self, now: float, interval: float) -> float:
        """Record the cgroup's memory.current for the run profile and return the next interval:
        at MAX_MEMORY_SAMPLES it keeps every other sample and samples half as often, so a long
        run keeps its whole span. An unreadable value is skipped."""
        try:
            value = (self._cgroup_path / "memory.current").read_text(encoding="ascii").strip()
        except (OSError, UnicodeDecodeError):
            return interval
        if not value.isdigit():
            return interval
        self._memory_samples.append((now, int(value)))
        if len(self._memory_samples) < MAX_MEMORY_SAMPLES:
            return interval
        del self._memory_samples[1::2]
        return interval * 2

    def _sample_cpu(self, now: float) -> None:
        """Record the cgroup's cumulative CPU (cpu.stat usage_usec and system_usec) beside the
        memory sample, for the profile of cores kept busy and the kernel's share. Only a counted
        run samples it, so a timed run reads nothing more; at MAX_MEMORY_SAMPLES it thins out as
        the memory samples do. An unreadable value is skipped."""
        try:
            text = (self._cgroup_path / "cpu.stat").read_text(encoding="ascii")
        except (OSError, UnicodeDecodeError):
            return
        fields: dict[str, int] = {}
        for line in text.splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[1].isdigit():
                fields[parts[0]] = int(parts[1])
        if "usage_usec" not in fields or "system_usec" not in fields:
            return
        self._cpu_samples.append((now, fields["usage_usec"], fields["system_usec"]))
        if len(self._cpu_samples) >= MAX_MEMORY_SAMPLES:
            del self._cpu_samples[1::2]

    def run_profile(self) -> dict[str, Any]:
        """The advisory run profile: the phase markers the worker wrote and the memory.current
        samples, each with this process's monotonic time, the cgroup's cumulative CPU samples and
        the hardware counts when they were asked for (counts, or the reason there are none). Read
        it after teardown."""
        return {
            "phase_markers": list(getattr(self, "_phase_markers", ())),
            "memory_samples": list(getattr(self, "_memory_samples", ())),
            "cpu_samples": list(getattr(self, "_cpu_samples", ())),
            "hardware_counters": getattr(self, "_hardware_counts", None),
        }

    def _record_execution_properties(
        self, properties: dict[str, str], observed_at: float
    ) -> bool:
        """Bind the systemd-owned worker identity and terminal timestamp.

        ``ExecMainPID`` and ``ExecMainExitTimestampMonotonic`` survive while
        ExecStopPost holds the transient unit, so this remains correct even
        when the worker exits before the polling thread's first cgroup read.
        The control process is never accepted as the worker main.
        """
        main_pid = properties.get("ExecMainPID", "")
        if not main_pid.isdigit() or int(main_pid) <= 0:
            main_pid = properties.get("MainPID", "")
        if main_pid.isdigit() and int(main_pid) > 0:
            bound_pid = int(main_pid)
            if self._main_pid is not None and self._main_pid != bound_pid:
                raise SupervisorError("worker-main process identity changed")
            self._main_pid = bound_pid
        terminal = str(properties.get("ExecMainCode", "")) == "1" and str(
            properties.get("ExecMainStatus", "")
        ).isdigit()
        if not terminal:
            return False
        exit_micros = properties.get("ExecMainExitTimestampMonotonic", "")
        if not exit_micros.isdigit() or int(exit_micros) <= 0:
            raise SupervisorError("worker-main exit timestamp is unavailable")
        if self._main_pid is None:
            raise SupervisorError("worker-main process identity is unavailable")
        self._terminal = properties
        self._terminal_snapshot_at = observed_at
        self._main_exit_time = int(exit_micros) / 1_000_000.0
        start_micros = properties.get("ExecMainStartTimestampMonotonic", "")
        self._main_start_time = (int(start_micros) / 1_000_000.0
                                 if start_micros.isdigit() and 0 < int(start_micros) <= int(exit_micros)
                                 else None)
        return True

    def _refresh_terminal_accounting(
        self, observed_at: float, *, fail_on_error: bool
    ) -> bool:
        """Refresh cgroup facts and, when available, worker terminal status.

        Resource-enforced termination does not necessarily report
        ``ExecMainCode=exited``. Capture the cgroup counters independently of
        that normal-exit condition so OOM and PID breaches remain classifiable.
        The return value only reports whether a worker-main terminal timestamp
        was observed; callers use the retained facts regardless.
        """
        try:
            properties = _show_properties(self.unit_name)
            terminal_observed = self._record_execution_properties(
                properties, observed_at
            )
            cgroup = self._unit_cgroup(required=False)
            if cgroup is not None:
                self._cgroup_terminal_facts = _cgroup_facts(cgroup)
            return terminal_observed
        except (OSError, SupervisorError, subprocess.SubprocessError) as exc:
            if fail_on_error:
                self._terminal_accounting_error = str(exc)[:200]
            return False

    @staticmethod
    def _proc_ppid(pid: int) -> int | None:
        """The PPid of a live process, or None once it is gone."""
        try:
            stat_line = Path(f"/proc/{pid}/stat").read_text()
            return int(stat_line.rsplit(")", 1)[1].split()[1])
        except (FileNotFoundError, ProcessLookupError, OSError, ValueError, IndexError):
            return None

    @staticmethod
    def _pid_executes(pid: int) -> bool:
        """True while pid still executes (present and not a zombie)."""
        try:
            stat_line = Path(f"/proc/{pid}/stat").read_text()
        except (FileNotFoundError, ProcessLookupError, OSError):
            return False
        state = stat_line.rsplit(")", 1)[1].split()[0]
        return state != "Z"

    @staticmethod
    def _pids_dead(pids: set[int]) -> bool:
        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline:
            all_gone = True
            for pid in pids:
                try:
                    stat_line = Path(f"/proc/{pid}/stat").read_text()
                except (FileNotFoundError, ProcessLookupError):
                    continue
                state = stat_line.rsplit(")", 1)[1].split()[0]
                if state != "Z":
                    all_gone = False
            if all_gone:
                return True
            time.sleep(0.1)
        return False

    def observed_descendants(self) -> set[int]:
        """Observed members that belong to the worker's own process tree.

        Classification is by parentage, not timing: a member is a descendant
        when its recorded PPid chain reaches the main pid. The boundary's own
        ExecStopPost is a systemd child (PPid 1) and is excluded regardless of
        when the sampler first saw it; under a starved sampler the stop-post
        and a real descendant can appear in the same death poll, so timing
        alone cannot separate them (a timing-only rule either falsely accused
        healthy workers of leaving survivors or missed real descendants).

        Timing remains the fallback when parentage is unknown (the process
        vanished before its PPid could be read) or when an orphaned attacker
        descendant was reparented to init: only then does "first observed
        strictly before the death poll" decide. A ppid-1 member first seen at
        or after the death poll is treated as the stop-post.
        """
        if self._main_pid is None:
            return set()
        cutoff = self._main_exit_time or float("inf")
        with self._members_lock:
            first_seen = dict(self._members_first_seen)
            ppids = dict(self._members_ppid)
        descendants: set[int] = set()
        for pid in first_seen:
            if pid == self._main_pid:
                continue
            if self._chain_reaches_main(pid, ppids):
                descendants.add(pid)
            elif first_seen[pid] < cutoff:
                # Unknown parentage, or an orphan (ppid 1) seen while the
                # main was still observable: the stop-post cannot satisfy
                # this; it does not exist before the main dies.
                descendants.add(pid)
        return descendants

    def _chain_reaches_main(
        self, pid: int, ppids: dict[int, int | None]
    ) -> bool:
        current = pid
        visited: set[int] = set()
        while current in ppids and current not in visited:
            visited.add(current)
            parent = ppids[current]
            if parent is None:
                return False
            if parent == self._main_pid:
                return True
            current = parent
        return False

    def stream_holders(
        self, process: subprocess.Popen
    ) -> tuple[GroupProbe, set[int]]:
        """Observed boundary members holding the stream after the main exited.

        systemd tears the unit down, killing the whole cgroup, as soon as
        the main process exits, so post-exit teardown cannot observe them.
        This hook is consulted while the drain loop is still waiting for
        stdout to close, using the sampler's observations; liveness is
        checked without reaping (a poll() here would destroy the
        process-group teardown's identity anchor on the default path).
        """
        if self._pid_executes(process.pid):
            # The launcher still executing means the worker main has not
            # exited yet (systemd-run --wait outlives the main through the
            # unit's terminal hold).
            return GroupProbe.EMPTY, set()
        now = time.monotonic()
        if self._holders_checked_at is not None and now - self._holders_checked_at < 0.2:
            return self._holders_cache
        self._holders_checked_at = now
        descendants = self.observed_descendants()
        if descendants:
            self._holders_cache = (GroupProbe.SURVIVORS, descendants)
            return self._holders_cache
        probe, members = self._cgroup_members()
        members = {pid for pid in members if pid != self._main_pid}
        self._holders_cache = (probe, members)
        return probe, members

    # -- containment -------------------------------------------------------

    def _unit_cgroup(self, *, required: bool) -> Path | None:
        """Return the pinned cgroup path, binding identity on first sight."""
        properties = _show_properties(self.unit_name)
        control_group = properties["ControlGroup"]
        if not control_group:
            if required:
                raise SupervisorError("supervised unit has no cgroup")
            return None
        candidate = _resolve_cgroup_path(control_group)
        if self._cgroup_path is None:
            self._cgroup_path = candidate
            self._accounting_started = True
        elif self._cgroup_path != candidate:
            raise SupervisorError("supervised unit cgroup identity changed")
        return self._cgroup_path

    def _cgroup_members(self) -> tuple[GroupProbe, set[int]]:
        """Enumerate the unit cgroup's members (never signals).

        A collected unit no longer has a cgroup: absence after deactivation
        is the confirmed-clean state (nothing can be left inside an absent
        cgroup). A unit that claims to be active without its cgroup is an
        accounting anomaly and stays unknown: fail closed.
        """
        try:
            properties = _show_properties(self.unit_name)
        except (OSError, SupervisorError, subprocess.SubprocessError):
            return GroupProbe.UNKNOWN, set()
        control_group = properties["ControlGroup"]
        if not control_group:
            if properties["ActiveState"] in ("inactive", "failed") or properties[
                "LoadState"
            ] == "not-found":
                return GroupProbe.EMPTY, set()
            return GroupProbe.UNKNOWN, set()
        try:
            cgroup = _resolve_cgroup_path(control_group)
            if self._cgroup_path is None:
                self._cgroup_path = cgroup
                self._accounting_started = True
            elif self._cgroup_path != cgroup:
                raise SupervisorError("supervised unit cgroup identity changed")
        except (OSError, SupervisorError):
            return GroupProbe.UNKNOWN, set()
        try:
            procs = (cgroup / "cgroup.procs").read_text(encoding="utf-8")
        except (OSError, UnicodeError):
            return GroupProbe.UNKNOWN, set()
        members: set[int] = set()
        for line in procs.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                members.add(int(line))
            except ValueError:
                return GroupProbe.UNKNOWN, set()
        return (GroupProbe.SURVIVORS if members else GroupProbe.EMPTY), members

    def teardown(
        self, process: subprocess.Popen, *, wait_for_exit: bool, wait_budget: float
    ) -> TeardownOutcome:
        """Terminate the unit boundary and confirm absence.

        Survivor classification comes from the sampler's observed members;
        teardown kills the unit (control-group KillMode covers every member,
        including ``setsid()`` descendants) and verifies the unit and its
        cgroup are gone. The cgroup id cannot be recycled while the unit
        exists, so unlike a bare pgid there is no signal-target recycling
        window. Observed descendants that were killed must be proven dead
        before any outcome is confirmed.
        """
        counting, self._hardware_counting = self._hardware_counting, None
        if counting is not None:
            self._hardware_counts = counting.finish()
        self._close_timed_cgroup_fd()
        if self._sampler_stop is not None:
            self._sampler_stop.set()
        if self._sampler_thread is not None:
            self._sampler_thread.join(timeout=2)
        worker_was_alive = process.poll() is None
        exit_code = process.returncode
        status_known = False
        observed = self.observed_descendants()
        probe_state, members = GroupProbe.UNKNOWN, set()
        confirmed = False
        try:
            if wait_for_exit and worker_was_alive:
                try:
                    process.wait(timeout=max(0.0, wait_budget))
                except subprocess.TimeoutExpired:
                    pass
            probe_state, members = self._cgroup_members()
            if self._main_pid is not None:
                members = {pid for pid in members if pid != self._main_pid}
                if not members and probe_state is GroupProbe.SURVIVORS:
                    probe_state = GroupProbe.EMPTY
            if observed:
                # The sampler's observation is authoritative and race-free:
                # these members were alive inside the boundary while the
                # worker main was executing.
                probe_state, members = GroupProbe.SURVIVORS, observed
            # Capture terminal accounting facts BEFORE the kill: systemd can
            # collect the unit the instant it dies, and the resource-limit
            # evidence (memory.events, pids.events) must survive the cgroup.
            # A read failure here is an explicit accounting error, never a
            # silent pass, because accounting has already started. A clean
            # absence (unit legitimately collected, ControlGroup empty) is
            # distinct: it raises nothing and leaves no error recorded.
            if self._terminal_accounting_error is None:
                self._refresh_terminal_accounting(
                    time.monotonic(), fail_on_error=True
                )
            # The launcher's exit code conflates the worker's status with
            # stop-job races (TimeoutStopSec=5 against the terminal-hold
            # sleep); ExecMain* is the worker's own terminal status.
            if (
                self._terminal is not None
                and self._terminal.get("ExecMainCode") == "1"
                and str(self._terminal.get("ExecMainStatus", "")).isdigit()
            ):
                exit_code = int(self._terminal["ExecMainStatus"])
            _kill_unit(self.unit_name)
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                pass
            exit_code = process.returncode
            # The unit is terminated and the launcher reaped: every write end
            # of the stderr pipe is gone, so settle the drain deterministically
            # under a bounded deadline before classifying.
            self._finalize_stderr_drain()
            # Measure the workspace BEFORE removing the unit directory:
            # terminal usage is the run's high-water evidence, not the
            # post-cleanup residue.
            if self._terminal_workspace is None and not self._workspace_removed:
                try:
                    self._terminal_workspace = self._per_attempt_workspace()
                except (OSError, SupervisorError) as exc:
                    self._terminal_workspace = None
                    self._terminal_accounting_error = (
                        self._terminal_accounting_error or str(exc)[:200]
                    )
            self._cleanup_verified = _cleanup_unit(self.unit_name, self._cgroup_path)
            if self._cleanup_verified:
                self._cleanup_workspace_after_unit()
            # The launcher's rc conflates the worker's exit with stop-job
            # races (TimeoutStopSec against the terminal-hold sleep). The
            # worker's own ExecMain* status is authoritative when captured;
            # a nonzero launcher rc without it cannot be attributed to the
            # worker at all.
            exit_code, status_known = _worker_exit_status(self._terminal, exit_code)
            # Observed descendants were killed with the unit: confirmation
            # requires proof they are gone, not that they never existed.
            observed_dead = not observed or self._pids_dead(observed)
            confirmed = (
                self._cleanup_verified
                and self._workspace_removed
                and self._accounting_started
                and probe_state is not GroupProbe.UNKNOWN
                and observed_dead
            )
        except (OSError, SupervisorError, subprocess.SubprocessError) as exc:
            # Accounting or teardown failure: never confirmed, never silent.
            self._diagnostic = str(exc)[:300]
        return TeardownOutcome(
            confirmed_empty=confirmed,
            descendants=probe_state,
            descendant_pids=members,
            exit_code=exit_code,
            worker_was_alive=worker_was_alive,
            limit_failure=self._limit_failure(),
            worker_status_known=status_known,
        )

    # -- evidence ----------------------------------------------------------

    def evidence(self) -> dict[str, Any]:
        with self._members_lock:
            members_observed = sorted(self._members_first_seen)
        return {
            "kind": self.kind,
            "claimed": self.claimed,
            "profile_id": self._profile["profile_id"],
            "profile_digest": self._profile_digest,
            "memory_bytes": self._profile["memory_bytes"],
            "unit": self.unit_name,
            "cgroup": str(self._cgroup_path) if self._cgroup_path else None,
            "cgroup_identity_bound": self._cgroup_path is not None,
            "accounting_started": self._accounting_started,
            "launcher_identity": self._tools,
            "environment_names": sorted(
                set(FIXED_ENVIRONMENT)
                | set(self._profile["environment_allowlist"])
            ),
            "requested_cpu_affinity": list(self._cpu_affinity),
            "terminal": self._terminal,
            "cgroup_terminal_facts": self._cgroup_terminal_facts,
            "timed_cpu_accounting": self._timed_cpu_accounting,
            "cleanup_verified": self._cleanup_verified,
            "workspace_removed": self._workspace_removed,
            "timing_boundary": self.timing_boundary,
            "timing_endpoint": "WORKER_MAIN_EXIT_MONOTONIC",
            "worker_main_exit_observed": self._main_exit_time is not None,
            "workspace_volume": self._volume,
            "main_pid": self._main_pid,
            "members_observed": members_observed,
            "descendants_observed": sorted(self.observed_descendants()),
            "workspace_terminal": self._terminal_workspace,
            "stdout_bytes_seen": self._stdout_bytes_seen,
            "stdout_limit": self._profile["stdout_bytes"],
            "stdout_exceeded": self._stdout_exceeded,
            "stderr_state": self._stderr_state,
            "stderr_bytes_seen": self._stderr_bytes_seen,
            "stderr_limit": self._stderr_bytes,
            "stderr_exceeded": self._stderr_exceeded,
            "stderr_diagnostic": self._stderr_diagnostic,
            "terminal_snapshot_at": self._terminal_snapshot_at,
            "terminal_accounting_error": self._terminal_accounting_error,
            "limit_failure": self._limit_failure(),
            "diagnostic": self._diagnostic,
        }


def _remove_tree(path: Path) -> bool:
    try:
        shutil.rmtree(path)
    except OSError:
        return False
    return not path.exists()


def requested_containment_mode() -> str:
    """Read the runner-owned containment mode; unknown values fail closed."""
    mode = os.environ.get(ORACLE_CONTAINMENT_MODE_ENV, CONTAINMENT_PROCESS_GROUP)
    if mode not in (CONTAINMENT_PROCESS_GROUP, CONTAINMENT_CGROUP_SUPERVISED):
        raise ContainmentError(
            f"unknown {ORACLE_CONTAINMENT_MODE_ENV}={mode!r}; expected "
            f"{CONTAINMENT_PROCESS_GROUP!r} or {CONTAINMENT_CGROUP_SUPERVISED!r}"
        )
    return mode


def build_requested_containment(
    wall_seconds: float,
    *,
    cpu_affinity: Sequence[int] = (),
    memory_bytes: int = DEFAULT_ORACLE_WORKER_MEMORY_BYTES,
    quota_headroom_slots: int = 0,
) -> tuple[str, Callable[[], CgroupSupervisedSeam | None]]:
    """Build the requested containment factory, failing closed, never falling back.

    Returns ``(mode, factory)``. The factory yields one fresh seam per worker
    launch, because a cgroup seam binds exactly one transient unit: the
    reference and candidate workers each get their own unit and cgroup, and
    each side's retained evidence names its own boundary. The process-group
    mode yields ``None`` (the protocol's default seam) and is recorded as
    explicitly non-contained. Requesting the cgroup boundary on a host that
    cannot provide it is a typed error, not a downgrade.
    """
    mode = requested_containment_mode()
    if mode == CONTAINMENT_PROCESS_GROUP:
        return mode, (lambda: None)
    workspace = os.environ.get(ORACLE_CONTAINMENT_WORKSPACE_ENV, "")
    if not workspace:
        raise ContainmentError(
            f"{ORACLE_CONTAINMENT_WORKSPACE_ENV} must name the dedicated tmpfs "
            "workspace mount for cgroup-supervised oracle containment"
        )

    def factory() -> CgroupSupervisedSeam:
        # The caller's validated campaign selects memory and affinity once;
        # every transient worker receives those same fixed containment limits.
        options: dict[str, Any] = {"wall_seconds": wall_seconds}
        if cpu_affinity:
            options["cpu_affinity"] = cpu_affinity
        if memory_bytes != DEFAULT_ORACLE_WORKER_MEMORY_BYTES:
            options["memory_bytes"] = memory_bytes
        if quota_headroom_slots:
            options["quota_headroom_slots"] = quota_headroom_slots
        return CgroupSupervisedSeam(Path(workspace), **options)

    # Construction is intentionally lazy. A seam owns one staged workspace and
    # transient unit; eagerly constructing a throwaway seam here would leak the
    # prepared workspace before either measured side starts.
    return mode, factory

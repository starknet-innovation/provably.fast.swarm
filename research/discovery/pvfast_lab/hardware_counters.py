"""Hardware event counts for one cgroup, kept in the advisory run profile.

The proof seam counts the worker's CPU cycles, instructions, cache misses and branch misses in
cgroup mode: one event group per CPU the worker may use, counting only while
the worker's own tasks run there, from the moment the seam binds the unit's cgroup (within about
50 ms of the worker's start) to teardown. Opening such events needs CAP_PERFMON: Ubuntu's
perf_event_paranoid of 4 refuses everyone else, so the operator unit holds that capability for
this alone. The counts never enter a decision, and nothing here raises: a failure leaves the
counts out and names its reason instead.
"""
from __future__ import annotations

import ctypes
import errno
import os
import platform
import struct
from pathlib import Path
from typing import Any, Iterable

# Name and PERF_TYPE_HARDWARE config of each counted event, in group order (the first leads).
# The rates the client shows need only these. Counting cost about 0.3% of wall time on a Zen 2
# host, the same share for two different provers, so it stays out of a pair's ratio.
EVENTS = (("cycles", 0), ("instructions", 1), ("cache_misses", 3), ("branch_misses", 5))
_PERF_TYPE_HARDWARE = 0
_PERF_FLAG_PID_CGROUP = 1 << 2
_PERF_FLAG_FD_CLOEXEC = 1 << 3
# TOTAL_TIME_ENABLED | TOTAL_TIME_RUNNING | GROUP: one read returns the whole group with the
# time it was enabled and the time it held the counters, so a shared PMU can be detected.
_READ_FORMAT = (1 << 0) | (1 << 1) | (1 << 3)
# PERF_ATTR_SIZE_VER7: type, size, config, sample period, sample type, read format and flags,
# zero-extended; a newer kernel treats the missing tail as zero.
_ATTR_SIZE = 128
_SYSCALL_NUMBERS = {"x86_64": 298, "aarch64": 241}
_libc: Any = None


def _error_code(exc: BaseException) -> str:
    code = getattr(exc, "errno", None)
    return errno.errorcode.get(code, "OSERROR") if isinstance(code, int) else "FAILED"


def _open_event(number: int, config: int, cgroup_fd: int, cpu: int, group_fd: int) -> int:
    global _libc
    if _libc is None:
        _libc = ctypes.CDLL(None, use_errno=True)
        _libc.syscall.restype = ctypes.c_long
    attr = struct.pack("=IIQQQQQ", _PERF_TYPE_HARDWARE, _ATTR_SIZE, config, 0, 0, _READ_FORMAT, 0)
    buffer = ctypes.create_string_buffer(attr.ljust(_ATTR_SIZE, b"\0"), _ATTR_SIZE)
    fd = _libc.syscall(number, buffer, cgroup_fd, cpu, group_fd,
                       _PERF_FLAG_PID_CGROUP | _PERF_FLAG_FD_CLOEXEC)
    if fd < 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))
    return int(fd)


class Counting:
    """The open event groups of one run; `finish` reads them once and closes everything."""

    def __init__(self) -> None:
        self.leaders: list[int] = []
        self.fds: list[int] = []
        self.error: str | None = None

    def close(self) -> None:
        for fd in self.fds:
            try:
                os.close(fd)
            except OSError:
                pass
        self.fds, self.leaders = [], []

    def finish(self) -> dict[str, Any]:
        """The counts so far, then close. A group that shared the PMU with other events is
        scaled by its enabled over running time and counted in `multiplexed_cpus`."""
        if self.error is not None or not self.leaders:
            self.close()
            return {"error": self.error or "NOT_STARTED"}
        totals = {name: 0 for name, _config in EVENTS}
        multiplexed = 0
        size = 8 * (3 + len(EVENTS))
        try:
            for leader in self.leaders:
                raw = os.read(leader, size)
                if len(raw) != size:
                    raise OSError(errno.EIO, "short perf group read")
                count, enabled, running, *values = struct.unpack(f"={3 + len(EVENTS)}Q", raw)
                if count != len(EVENTS):
                    raise OSError(errno.EIO, "perf group size changed")
                if running < enabled:
                    multiplexed += 1
                if running == 0:
                    continue
                for (name, _config), value in zip(EVENTS, values):
                    totals[name] += value if running == enabled else round(value * enabled / running)
        except Exception as exc:  # advisory: never fail the run over a count
            self.close()
            return {"error": _error_code(exc)}
        self.close()
        return {"counts": totals, "multiplexed_cpus": multiplexed}


def start(cgroup: Path, cpus: Iterable[int]) -> Counting:
    """Begin counting `cgroup` on each of `cpus`; on any failure the counting holds a reason."""
    counting = Counting()
    number = _SYSCALL_NUMBERS.get(platform.machine())
    if platform.system() != "Linux" or number is None:
        counting.error = "UNSUPPORTED"
        return counting
    cpus = sorted(set(cpus))
    if not cpus:
        counting.error = "NO_CPUS"
        return counting
    try:
        cgroup_fd = os.open(cgroup, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    except OSError as exc:
        counting.error = _error_code(exc)
        return counting
    try:
        for cpu in cpus:
            leader = _open_event(number, EVENTS[0][1], cgroup_fd, cpu, -1)
            counting.fds.append(leader)
            counting.leaders.append(leader)
            for _name, config in EVENTS[1:]:
                counting.fds.append(_open_event(number, config, cgroup_fd, cpu, leader))
    except Exception as exc:  # advisory: never fail the run over a count
        counting.error = _error_code(exc)
        counting.close()
    finally:
        os.close(cgroup_fd)
    return counting

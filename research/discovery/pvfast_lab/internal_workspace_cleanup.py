"""Fail-closed cleanup of stale internal-proof workspaces.

The internal operator and every standalone confirmation share one host lock.  A
hard kill can stop their transient units before Python removes the bounded
tmpfs workspaces, so the service runs this cleanup while holding that lock
before it asks for another lease.
"""
from __future__ import annotations

import contextlib
import fcntl
import os
import re
import shutil
import stat
import subprocess
from collections.abc import Iterator
from pathlib import Path


class WorkspaceCleanupError(RuntimeError):
    pass


_BUILD_NAME = re.compile(r"internal-build-[0-9a-f]{24}")
_ORACLE_NAME = re.compile(r"oracle-[0-9a-f]{12}")
_PRIVATE_TMP_NAME = re.compile(r"\.pvfast-tmp-pvfast-oracle-worker-[0-9a-f]{12}")
_UNIT_PREFIXES = ("pvfast-internal-", "pvfast-oracle-worker-")


def _trusted_directory(path: Path) -> tuple[Path, int]:
    try:
        path_metadata = path.lstat()
        if not stat.S_ISDIR(path_metadata.st_mode):
            raise WorkspaceCleanupError(f"cleanup directory is not a directory: {path}")
        resolved = path.resolve(strict=True)
        descriptor = os.open(
            resolved, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
        )
    except WorkspaceCleanupError:
        raise
    except OSError as exc:
        raise WorkspaceCleanupError(f"cleanup directory is unavailable: {path}") from exc
    metadata = os.fstat(descriptor)
    if (
        not stat.S_ISDIR(metadata.st_mode)
        or metadata.st_uid != os.geteuid()
        or stat.S_IMODE(metadata.st_mode) & 0o022
    ):
        os.close(descriptor)
        raise WorkspaceCleanupError(f"cleanup directory is not operator-owned: {path}")
    return resolved, descriptor


@contextlib.contextmanager
def _exclusive_host_lock(path: Path) -> Iterator[None]:
    parent, parent_fd = _trusted_directory(path.parent)
    del parent
    try:
        flags = os.O_RDWR | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW
        descriptor = os.open(path.name, flags, 0o600, dir_fd=parent_fd)
        metadata = os.fstat(descriptor)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_uid != os.geteuid()
            or stat.S_IMODE(metadata.st_mode) & 0o077
        ):
            raise WorkspaceCleanupError("host lock is not private and operator-owned")
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise WorkspaceCleanupError("another evaluator operation holds the host lock") from exc
        yield
    except OSError as exc:
        raise WorkspaceCleanupError("host lock is unavailable") from exc
    finally:
        if "descriptor" in locals():
            os.close(descriptor)
        os.close(parent_fd)


def _matching_unit(name: str) -> bool:
    return name.endswith(".service") and name.startswith(_UNIT_PREFIXES)


def _assert_no_live_units(systemctl: Path) -> None:
    try:
        units = subprocess.run(
            [
                str(systemctl), "list-units", "--all", "--type=service",
                "--no-legend", "--plain",
            ],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=30,
            check=True,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise WorkspaceCleanupError("systemd unit inventory failed") from exc
    for line in units.stdout.splitlines():
        fields = line.split(None, 4)
        if (
            len(fields) >= 4
            and _matching_unit(fields[0])
            and fields[2] not in {"inactive", "failed"}
        ):
            raise WorkspaceCleanupError(f"matching evaluator unit is still {fields[2]}")

    try:
        jobs = subprocess.run(
            [str(systemctl), "list-jobs", "--no-legend", "--plain"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=30,
            check=True,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise WorkspaceCleanupError("systemd job inventory failed") from exc
    for line in jobs.stdout.splitlines():
        fields = line.split()
        if any(_matching_unit(field) for field in fields):
            raise WorkspaceCleanupError("matching evaluator unit has a queued systemd job")


def _mount_points() -> set[Path]:
    points: set[Path] = set()
    try:
        lines = Path("/proc/self/mountinfo").read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise WorkspaceCleanupError("mount table is unavailable") from exc
    escapes = {"\\040": " ", "\\011": "\t", "\\012": "\n", "\\134": "\\"}
    for line in lines:
        fields = line.split()
        if len(fields) < 5:
            raise WorkspaceCleanupError("mount table is malformed")
        value = fields[4]
        for encoded, decoded in escapes.items():
            value = value.replace(encoded, decoded)
        points.add(Path(value))
    return points


def _remove_matching_children(root: Path, pattern: re.Pattern[str], mounts: set[Path]) -> list[str]:
    resolved, parent_fd = _trusted_directory(root)
    removed: list[str] = []
    try:
        parent_metadata = os.fstat(parent_fd)
        for name in sorted(os.listdir(parent_fd)):
            if pattern.fullmatch(name) is None:
                continue
            target = resolved / name
            if any(mount == target or target in mount.parents for mount in mounts):
                raise WorkspaceCleanupError(f"refusing to remove mounted workspace: {target}")
            try:
                child_fd = os.open(
                    name, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
                    dir_fd=parent_fd,
                )
            except OSError as exc:
                raise WorkspaceCleanupError(
                    f"stale workspace is not an ordinary directory: {target}"
                ) from exc
            try:
                anchored = os.fstat(child_fd)
                observed = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
                if (
                    not stat.S_ISDIR(anchored.st_mode)
                    or (anchored.st_dev, anchored.st_ino) != (observed.st_dev, observed.st_ino)
                    or anchored.st_dev != parent_metadata.st_dev
                ):
                    raise WorkspaceCleanupError(f"stale workspace identity is unsafe: {target}")
            finally:
                os.close(child_fd)
            try:
                shutil.rmtree(name, dir_fd=parent_fd)
            except OSError as exc:
                raise WorkspaceCleanupError(f"stale workspace cleanup failed: {target}") from exc
            removed.append(str(target))
        os.fsync(parent_fd)
    finally:
        os.close(parent_fd)
    return removed


def cleanup_stale_workspaces(
    *, build_root: Path, proof_root: Path, host_lock: Path, systemctl: Path
) -> list[str]:
    """Remove only exact stale workspace names while no evaluator can race cleanup."""
    if not systemctl.is_absolute() or not systemctl.is_file() or systemctl.is_symlink():
        raise WorkspaceCleanupError("systemctl executable is unavailable")
    with _exclusive_host_lock(host_lock):
        _assert_no_live_units(systemctl)
        mounts = _mount_points()
        removed = _remove_matching_children(build_root, _BUILD_NAME, mounts)
        removed += _remove_matching_children(proof_root, _ORACLE_NAME, mounts)
        removed += _remove_matching_children(proof_root, _PRIVATE_TMP_NAME, mounts)
        return removed

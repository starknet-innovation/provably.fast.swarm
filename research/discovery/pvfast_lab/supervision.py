from __future__ import annotations

import dataclasses
import enum
import grp
import os
import platform
import pwd
import re
import shutil
import signal
import stat
import subprocess
import threading
import time
from pathlib import Path
from typing import Any, Sequence

from .core import canonical_json_bytes, sha256_bytes, sha256_file


SUPERVISOR_SCHEMA_VERSION = 1
SUPERVISOR_PROFILE_ID = "linux-systemd-cgroup-v2-owner-operated-v1"
SUPERVISOR_KIND = "LINUX_SYSTEMD_CGROUP_V2"
SUPERVISOR_TRUTH_LABEL = "OWNER_OPERATED_RESOURCE_CONTAINMENT"
SYSTEMD_RUN_PATH = Path("/usr/bin/systemd-run")
SYSTEMCTL_PATH = Path("/usr/bin/systemctl")
TERMINAL_HOLD_PATH = Path("/usr/bin/sleep")
TERMINAL_HOLD_SECONDS = 5
MIN_CPU_QUOTA_PERCENT = 1
CGROUP_ROOT = Path("/sys/fs/cgroup")
SAFE_UNIT_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,95}$")
SAFE_PARENT_UNIT_RE = re.compile(r"^[a-z0-9][a-z0-9_.@:-]{0,126}\.service$")
PARENT_UNIT_ENV = "PVFAST_EVALUATOR_PARENT_UNIT"
SAFE_SYSTEMD_PATH_RE = re.compile(r"^/[A-Za-z0-9_./@:+-]+$")
ENV_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,63}$")
FIXED_ENVIRONMENT = {
    "HOME": "/tmp/pvfast-home",
    "LANG": "C.UTF-8",
    "LC_ALL": "C.UTF-8",
    "PATH": "/usr/local/bin:/usr/bin:/bin",
    "TZ": "UTC",
}
# Credential values are never serialized or placed in systemd-run's argv.
# `--setenv=NAME` asks systemd-run to forward only the named value from its
# own deliberately reduced environment over D-Bus.
ALLOWED_FORWARDED_ENV_NAMES = frozenset(
    {"ANTHROPIC_API_KEY", "OPENAI_API_KEY"}
)


class SupervisorError(RuntimeError):
    pass


def _parent_unit_properties() -> list[str]:
    parent = os.environ.get(PARENT_UNIT_ENV)
    if parent is None:
        return []
    if SAFE_PARENT_UNIT_RE.fullmatch(parent) is None:
        raise SupervisorError("supervisor parent unit is invalid")
    return [
        _systemd_property("BindsTo", parent),
        _systemd_property("After", parent),
    ]


class SupervisorStatus(str, enum.Enum):
    COMPLETED = "COMPLETED"
    NONZERO_EXIT = "NONZERO_EXIT"
    TIMED_OUT = "TIMED_OUT"
    CPU_LIMIT = "CPU_LIMIT"
    MEMORY_LIMIT = "MEMORY_LIMIT"
    PID_LIMIT = "PID_LIMIT"
    WORKSPACE_LIMIT = "WORKSPACE_LIMIT"
    STDOUT_LIMIT = "STDOUT_LIMIT"
    STDERR_LIMIT = "STDERR_LIMIT"
    PROMPT_DELIVERY_FAILED = "PROMPT_DELIVERY_FAILED"
    ACCOUNTING_FAILED = "ACCOUNTING_FAILED"
    CLEANUP_FAILED = "CLEANUP_FAILED"
    UNSUPPORTED = "UNSUPPORTED"


@dataclasses.dataclass(frozen=True)
class SupervisorProcessResult:
    stdout: bytes
    stderr: bytes
    duration_seconds: float
    returncode: int
    status: SupervisorStatus
    evidence: dict[str, Any]


def _require_exact_keys(value: Any, required: set[str], context: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise SupervisorError(f"{context} must be an object")
    missing = required - value.keys()
    unknown = value.keys() - required
    if missing or unknown:
        raise SupervisorError(
            f"{context} keys mismatch; missing={sorted(missing)}, unknown={sorted(unknown)}"
        )
    return value


def _bounded_positive_int(value: Any, *, low: int, high: int, context: str) -> int:
    if type(value) is not int or not low <= value <= high:
        raise SupervisorError(f"{context} must be in [{low}, {high}]")
    return value


def _cpu_quota_percent(profile: dict[str, Any]) -> int:
    """Derive a conservative whole-percent cgroup rate cap from total budget."""
    quota = profile["aggregate_cpu_seconds"] * 100 // profile["wall_seconds"]
    if quota < MIN_CPU_QUOTA_PERCENT:
        raise SupervisorError(
            "aggregate_cpu_seconds cannot produce the minimum systemd CPU quota"
        )
    return quota


def _normalized_cpu_affinity(cpu_affinity: Sequence[int]) -> tuple[int, ...]:
    """Return a canonical explicit CPU set for a transient unit."""
    if any(type(cpu) is not int or not 0 <= cpu <= 4095 for cpu in cpu_affinity):
        raise SupervisorError("CPU affinity entries must be integers in [0, 4095]")
    normalized = tuple(sorted(set(cpu_affinity)))
    if tuple(cpu_affinity) != normalized:
        raise SupervisorError("CPU affinity entries must be sorted and unique")
    return normalized


def _validate_sha256(value: Any, context: str) -> str:
    if not isinstance(value, str) or re.fullmatch(r"[0-9a-f]{64}", value) is None:
        raise SupervisorError(f"{context} must be canonical SHA-256")
    return value


def _validate_tool_identity(value: Any, *, expected_path: Path, context: str) -> dict[str, str]:
    identity = _require_exact_keys(
        value, {"path", "resolved_path", "sha256"}, context
    )
    if identity["path"] != str(expected_path):
        raise SupervisorError(f"{context} selects an unsupported path")
    resolved = identity["resolved_path"]
    if not isinstance(resolved, str) or not Path(resolved).is_absolute():
        raise SupervisorError(f"{context} resolved_path must be absolute")
    _validate_sha256(identity["sha256"], f"{context} sha256")
    return identity


def validate_supervisor_profile(
    profile: Any, *, wall_seconds: int, max_output_bytes: int
) -> dict[str, Any]:
    profile = _require_exact_keys(
        profile,
        {
            "schema_version",
            "profile_id",
            "kind",
            "truth_label",
            "runtime_user",
            "runtime_group",
            "wall_seconds",
            "aggregate_cpu_seconds",
            "memory_bytes",
            "swap_bytes",
            "pids_max",
            "workspace_bytes",
            "workspace_inodes",
            "stdout_bytes",
            "stderr_bytes",
            "environment_allowlist",
            "network_policy",
            "teardown_policy",
            "terminal_hold_seconds",
            "launcher_identity",
        },
        "supervisor profile",
    )
    if profile["schema_version"] != SUPERVISOR_SCHEMA_VERSION:
        raise SupervisorError("unsupported supervisor schema")
    if profile["profile_id"] != SUPERVISOR_PROFILE_ID:
        raise SupervisorError("unsupported supervisor profile_id")
    if profile["kind"] != SUPERVISOR_KIND:
        raise SupervisorError("unsupported supervisor kind")
    if profile["truth_label"] != SUPERVISOR_TRUTH_LABEL:
        raise SupervisorError("supervisor truth label is invalid")
    if profile["runtime_user"] != "nobody" or profile["runtime_group"] != "nogroup":
        raise SupervisorError("the first supervisor profile requires nobody:nogroup")
    if profile["wall_seconds"] != wall_seconds:
        raise SupervisorError("supervisor wall_seconds does not match the coordination budget")
    minimum_cpu_seconds = max(
        1,
        (wall_seconds * MIN_CPU_QUOTA_PERCENT + 99) // 100,
    )
    _bounded_positive_int(
        profile["aggregate_cpu_seconds"],
        low=minimum_cpu_seconds,
        high=wall_seconds * 32,
        context="aggregate_cpu_seconds",
    )
    _cpu_quota_percent(profile)
    _bounded_positive_int(
        profile["memory_bytes"],
        low=256 * 1024 * 1024,
        high=256 * 1024 * 1024 * 1024,
        context="memory_bytes",
    )
    if profile["swap_bytes"] != 0:
        raise SupervisorError("the first supervisor profile requires swap_bytes=0")
    _bounded_positive_int(profile["pids_max"], low=16, high=4096, context="pids_max")
    _bounded_positive_int(
        profile["workspace_bytes"],
        low=256 * 1024 * 1024,
        high=256 * 1024 * 1024 * 1024,
        context="workspace_bytes",
    )
    _bounded_positive_int(
        profile["workspace_inodes"], low=4096, high=10_000_000, context="workspace_inodes"
    )
    stdout_bytes = _bounded_positive_int(
        profile["stdout_bytes"], low=4096, high=max_output_bytes, context="stdout_bytes"
    )
    stderr_bytes = _bounded_positive_int(
        profile["stderr_bytes"], low=4096, high=max_output_bytes, context="stderr_bytes"
    )
    if stdout_bytes + stderr_bytes > max_output_bytes:
        raise SupervisorError("stdout and stderr ceilings exceed the coordination output budget")
    environment = profile["environment_allowlist"]
    if (
        not isinstance(environment, list)
        or environment != sorted(set(environment))
        or not all(isinstance(name, str) and ENV_NAME_RE.fullmatch(name) for name in environment)
    ):
        raise SupervisorError("environment_allowlist must be a sorted unique name list")
    environment_names = frozenset(environment)
    if not environment_names.issubset(ALLOWED_FORWARDED_ENV_NAMES):
        raise SupervisorError("environment_allowlist contains an unapproved variable")
    if profile["network_policy"] not in {
        "EGRESS_ALLOWED_AGENT_API", "NO_NETWORK",
    }:
        raise SupervisorError("supervisor network policy is unsupported")
    if profile["teardown_policy"] != "SYSTEMD_CGROUP_KILL_AND_ABSENCE_VERIFY":
        raise SupervisorError("unsupported supervisor teardown policy")
    if profile["terminal_hold_seconds"] != TERMINAL_HOLD_SECONDS:
        raise SupervisorError("unsupported terminal accounting hold")
    launcher = _require_exact_keys(
        profile["launcher_identity"],
        {"identity_type", "systemd_run", "systemctl", "terminal_hold"},
        "launcher_identity",
    )
    if launcher["identity_type"] != "SYSTEMD_TOOL_SET_SHA256":
        raise SupervisorError("unsupported launcher identity type")
    _validate_tool_identity(
        launcher["systemd_run"],
        expected_path=SYSTEMD_RUN_PATH,
        context="launcher_identity systemd_run",
    )
    _validate_tool_identity(
        launcher["systemctl"],
        expected_path=SYSTEMCTL_PATH,
        context="launcher_identity systemctl",
    )
    _validate_tool_identity(
        launcher["terminal_hold"],
        expected_path=TERMINAL_HOLD_PATH,
        context="launcher_identity terminal_hold",
    )
    return profile


def supervisor_profile_digest(profile: dict[str, Any]) -> str:
    return sha256_bytes(canonical_json_bytes(profile))


def supervisor_contract() -> dict[str, Any]:
    return {
        "schema_version": SUPERVISOR_SCHEMA_VERSION,
        "profile_id": SUPERVISOR_PROFILE_ID,
        "kind": SUPERVISOR_KIND,
        "truth_label": SUPERVISOR_TRUTH_LABEL,
        "runtime_user": "nobody",
        "runtime_group": "nogroup",
        "fixed_environment_names": sorted(FIXED_ENVIRONMENT),
        "allowed_forwarded_environment": sorted(ALLOWED_FORWARDED_ENV_NAMES),
        "network_policy": "EGRESS_ALLOWED_AGENT_API",
        "teardown_policy": "SYSTEMD_CGROUP_KILL_AND_ABSENCE_VERIFY",
        "temporary_storage_policy": "ONE_ACCOUNTED_WORKSPACE_FOR_WORKTREE_TMP_AND_SHM",
        "dynamic_inaccessible_roots": ["SOURCE", "EVALUATOR", "ARTIFACTS"],
        "terminal_hold_seconds": TERMINAL_HOLD_SECONDS,
        "direct_fallback": False,
        "hostile_public_submission_boundary": False,
    }


def _tool_identity(path: Path) -> dict[str, str]:
    resolved = path.resolve(strict=True)
    if not resolved.is_file():
        raise SupervisorError(f"supervisor tool is not a regular file: {path}")
    return {
        "path": str(path),
        "resolved_path": str(resolved),
        "sha256": sha256_file(resolved),
    }


def supervisor_executable_identity() -> dict[str, Any]:
    return {
        "identity_type": "SYSTEMD_TOOL_SET_SHA256",
        "systemd_run": _tool_identity(SYSTEMD_RUN_PATH),
        "systemctl": _tool_identity(SYSTEMCTL_PATH),
        "terminal_hold": _tool_identity(TERMINAL_HOLD_PATH),
    }


def make_supervisor_profile(
    *,
    wall_seconds: int,
    max_output_bytes: int,
    aggregate_cpu_seconds: int,
    memory_bytes: int,
    pids_max: int,
    workspace_bytes: int,
    workspace_inodes: int,
    environment_allowlist: Sequence[str] = (),
) -> dict[str, Any]:
    """Create a host-bound profile; callers still validate it with the plan."""
    if platform.system() != "Linux":
        raise SupervisorError("supervisor profiles can only be generated on Linux")
    stdout_bytes = max_output_bytes // 2
    stderr_bytes = max_output_bytes - stdout_bytes
    profile = {
        "schema_version": SUPERVISOR_SCHEMA_VERSION,
        "profile_id": SUPERVISOR_PROFILE_ID,
        "kind": SUPERVISOR_KIND,
        "truth_label": SUPERVISOR_TRUTH_LABEL,
        "runtime_user": "nobody",
        "runtime_group": "nogroup",
        "wall_seconds": wall_seconds,
        "aggregate_cpu_seconds": aggregate_cpu_seconds,
        "memory_bytes": memory_bytes,
        "swap_bytes": 0,
        "pids_max": pids_max,
        "workspace_bytes": workspace_bytes,
        "workspace_inodes": workspace_inodes,
        "stdout_bytes": stdout_bytes,
        "stderr_bytes": stderr_bytes,
        "environment_allowlist": sorted(set(environment_allowlist)),
        "network_policy": "EGRESS_ALLOWED_AGENT_API",
        "teardown_policy": "SYSTEMD_CGROUP_KILL_AND_ABSENCE_VERIFY",
        "terminal_hold_seconds": TERMINAL_HOLD_SECONDS,
        "launcher_identity": supervisor_executable_identity(),
    }
    return validate_supervisor_profile(
        profile, wall_seconds=wall_seconds, max_output_bytes=max_output_bytes
    )


def _runtime_ids(profile: dict[str, Any]) -> tuple[int, int]:
    try:
        user = pwd.getpwnam(profile["runtime_user"])
        group = grp.getgrnam(profile["runtime_group"])
    except KeyError as exc:
        raise SupervisorError("supervisor runtime account is unavailable") from exc
    if user.pw_uid == 0 or group.gr_gid == 0:
        raise SupervisorError("supervisor runtime account must be unprivileged")
    return user.pw_uid, group.gr_gid


def prepare_supervised_workspace(
    cwd: Path, *, workspace_root: Path, profile: dict[str, Any]
) -> dict[str, int]:
    """Give only the disposable worktree to the unprivileged agent account."""
    if platform.system() != "Linux" or os.geteuid() != 0:
        raise SupervisorError("workspace preparation requires root on Linux")
    resolved_root = workspace_root.resolve(strict=True)
    resolved_cwd = cwd.resolve(strict=True)
    try:
        resolved_cwd.relative_to(resolved_root)
    except ValueError as exc:
        raise SupervisorError("agent worktree is outside the supervised workspace") from exc
    uid, gid = _runtime_ids(profile)
    os.chown(resolved_cwd, uid, gid, follow_symlinks=False)
    entry_count = 1
    for root, directories, files in os.walk(resolved_cwd, topdown=True, followlinks=False):
        for name in directories + files:
            entry = Path(root) / name
            metadata = entry.lstat()
            mode = metadata.st_mode
            if not (
                stat.S_ISDIR(mode)
                or stat.S_ISREG(mode)
                or stat.S_ISLNK(mode)
            ):
                raise SupervisorError("agent worktree contains an unsupported special file")
            os.chown(entry, uid, gid, follow_symlinks=False)
            entry_count += 1
    return {"runtime_uid": uid, "runtime_gid": gid, "owned_entries": entry_count}


def _prepare_private_tmp(
    *, workspace_root: Path, unit_name: str, profile: dict[str, Any]
) -> Path:
    """Create per-run temporary paths inside the bounded workspace volume."""
    if SAFE_UNIT_RE.fullmatch(unit_name) is None:
        raise SupervisorError("invalid supervisor unit name")
    resolved_root = workspace_root.resolve(strict=True)
    private_tmp = resolved_root / f".pvfast-tmp-{unit_name}"
    if private_tmp.exists() or private_tmp.is_symlink():
        raise SupervisorError("supervisor private tmp path already exists")
    uid, gid = _runtime_ids(profile)
    private_tmp.mkdir(mode=0o700)
    os.chown(private_tmp, uid, gid, follow_symlinks=False)
    private_shm = private_tmp / "shm"
    private_shm.mkdir(mode=0o700)
    os.chown(private_shm, uid, gid, follow_symlinks=False)
    return private_tmp


def _cleanup_private_tmp(private_tmp: Path | None) -> bool:
    if private_tmp is None:
        return True
    try:
        if private_tmp.is_symlink() or not private_tmp.is_dir():
            return False
        shutil.rmtree(private_tmp)
        return not private_tmp.exists() and not private_tmp.is_symlink()
    except OSError:
        return False


def _decode_mountinfo_path(value: str) -> str:
    replacements = {
        "\\040": " ",
        "\\011": "\t",
        "\\012": "\n",
        "\\134": "\\",
    }
    pieces: list[str] = []
    cursor = 0
    while cursor < len(value):
        if value[cursor] != "\\":
            pieces.append(value[cursor])
            cursor += 1
            continue
        escaped = value[cursor : cursor + 4]
        if escaped not in replacements:
            raise SupervisorError("mountinfo path contains an unsupported escape")
        pieces.append(replacements[escaped])
        cursor += 4
    return "".join(pieces)


def _mount_record(path: Path) -> dict[str, str] | None:
    target = path.resolve(strict=True)
    best_mount: tuple[int, dict[str, str]] | None = None
    mount_identities: list[tuple[str, str]] = []
    with Path("/proc/self/mountinfo").open("r", encoding="utf-8") as handle:
        for raw_line in handle:
            fields = raw_line.rstrip("\n").split()
            try:
                separator = fields.index("-")
            except ValueError as exc:
                raise SupervisorError("mountinfo contains a malformed row") from exc
            if separator + 1 >= len(fields) or len(fields) < 6:
                raise SupervisorError("mountinfo contains a truncated row")
            filesystem_type = fields[separator + 1]
            mount_identities.append((fields[2], filesystem_type))
            mount_point = Path(_decode_mountinfo_path(fields[4]))
            try:
                target.relative_to(mount_point)
            except ValueError:
                continue
            score = len(mount_point.parts)
            if best_mount is None or score > best_mount[0]:
                best_mount = (
                    score,
                    {
                        "mount_point": str(mount_point),
                        "mount_root": _decode_mountinfo_path(fields[3]),
                        "filesystem_type": filesystem_type,
                        "device": fields[2],
                    },
                )
    if best_mount is None:
        return None
    record = best_mount[1]
    record["visible_device_mounts"] = str(
        sum(
            device == record["device"] and kind == record["filesystem_type"]
            for device, kind in mount_identities
        )
    )
    return record


def _workspace_usage(path: Path) -> tuple[int, int]:
    facts = os.statvfs(path)
    if (
        facts.f_frsize <= 0
        or facts.f_blocks < 0
        or not 0 <= facts.f_bfree <= facts.f_blocks
        or facts.f_files <= 0
        or not 0 <= facts.f_ffree <= facts.f_files
    ):
        raise SupervisorError("workspace volume counters are inconsistent")
    used_bytes = (facts.f_blocks - facts.f_bfree) * facts.f_frsize
    used_inodes = facts.f_files - facts.f_ffree
    return used_bytes, used_inodes


def _verify_workspace_volume(workspace_root: Path, profile: dict[str, Any]) -> dict[str, Any]:
    resolved = workspace_root.resolve(strict=True)
    if workspace_root.is_symlink() or not resolved.is_dir():
        raise SupervisorError("supervisor workspace root must be a real directory")
    mount = _mount_record(resolved)
    if mount is None or mount["filesystem_type"] != "tmpfs":
        raise SupervisorError("supervisor workspace root must be a dedicated tmpfs mount")
    if Path(mount["mount_point"]).resolve(strict=True) != resolved:
        raise SupervisorError("supervisor workspace root must be the tmpfs mount point")
    if mount["mount_root"] != "/" or mount["visible_device_mounts"] != "1":
        raise SupervisorError("supervisor workspace tmpfs must have a unique fresh root")
    facts = os.statvfs(resolved)
    total_bytes = facts.f_blocks * facts.f_frsize
    total_inodes = facts.f_files
    if total_bytes > profile["workspace_bytes"]:
        raise SupervisorError("workspace tmpfs is larger than the bound profile permits")
    if total_inodes > profile["workspace_inodes"]:
        raise SupervisorError("workspace tmpfs inode ceiling exceeds the bound profile")
    used_bytes, used_inodes = _workspace_usage(resolved)
    return {
        "mount_type": mount["filesystem_type"],
        "mount_root": mount["mount_root"],
        "total_bytes": total_bytes,
        "total_inodes": total_inodes,
        "initial_used_bytes": used_bytes,
        "initial_used_inodes": used_inodes,
    }


def _clean_supervised_environment(profile: dict[str, Any]) -> dict[str, str]:
    values = dict(FIXED_ENVIRONMENT)
    for name in profile["environment_allowlist"]:
        if name not in os.environ or not os.environ[name]:
            raise SupervisorError(f"required forwarded environment value is unavailable: {name}")
        values[name] = os.environ[name]
    return values


def _systemd_property(name: str, value: str | int) -> str:
    return f"--property={name}={value}"


def _inaccessible_path_list(
    paths: Sequence[Path], *, cwd: Path, private_tmp: Path
) -> tuple[str, ...]:
    """Resolve evaluator-owned roots that must be hidden from an agent."""
    resolved_cwd = cwd.resolve(strict=True)
    resolved_tmp = private_tmp.resolve(strict=True)
    inaccessible: set[str] = set()
    for path in paths:
        resolved = Path(path).resolve(strict=True)
        if (
            resolved == resolved_cwd
            or resolved == resolved_tmp
            or resolved_cwd.is_relative_to(resolved)
            or resolved.is_relative_to(resolved_cwd)
            or resolved_tmp.is_relative_to(resolved)
            or resolved.is_relative_to(resolved_tmp)
        ):
            raise SupervisorError(
                "an inaccessible host path overlaps the supervised workspace"
            )
        rendered = str(resolved)
        if SAFE_SYSTEMD_PATH_RE.fullmatch(rendered) is None:
            raise SupervisorError(
                "an inaccessible host path cannot be represented safely for systemd"
            )
        inaccessible.add(rendered)
    return tuple(sorted(inaccessible))


def _read_only_runtime_bind_list(
    paths: Sequence[Path], *, cwd: Path, private_tmp: Path
) -> tuple[str, ...]:
    """Validate and render the exact shared-library files exposed to a worker."""
    resolved_cwd = cwd.resolve(strict=True)
    resolved_tmp = private_tmp.resolve(strict=True)
    bindings: set[str] = set()
    for path in paths:
        destination = Path(path)
        if (not destination.is_absolute()
                or ".." in destination.parts
                or SAFE_SYSTEMD_PATH_RE.fullmatch(str(destination)) is None):
            raise SupervisorError("a runtime dependency path is not an absolute real file")
        prefix = Path("/")
        for part in destination.parts[1:]:
            prefix /= part
            prefix_info = prefix.lstat()
            if prefix_info.st_uid not in {0, os.geteuid()}:
                raise SupervisorError("a runtime dependency path has a foreign link")
            if (stat.S_ISDIR(prefix_info.st_mode) and prefix_info.st_mode & 0o022
                    and not (prefix_info.st_uid == 0
                             and prefix_info.st_mode & stat.S_ISVTX)):
                raise SupervisorError("a runtime dependency path has a mutable ancestor")
        resolved = destination.resolve(strict=True)
        info = resolved.stat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid not in {0, os.geteuid()}
                or info.st_mode & 0o022
                or resolved.is_relative_to(resolved_cwd)
                or resolved.is_relative_to(resolved_tmp)
                or SAFE_SYSTEMD_PATH_RE.fullmatch(str(resolved)) is None):
            raise SupervisorError("a runtime dependency is not an immutable system file")
        ancestor = resolved.parent
        while True:
            ancestor_info = ancestor.stat()
            sticky_root = bool(
                ancestor_info.st_uid == 0 and stat.S_ISDIR(ancestor_info.st_mode)
                and ancestor_info.st_mode & stat.S_ISVTX
            )
            if (not stat.S_ISDIR(ancestor_info.st_mode)
                    or ancestor_info.st_uid not in {0, os.geteuid()}
                    or (ancestor_info.st_mode & 0o022 and not sticky_root)):
                raise SupervisorError("a runtime dependency has a mutable ancestor")
            if ancestor.parent == ancestor:
                break
            ancestor = ancestor.parent
        bindings.add(f"{resolved}:{destination}")
    return tuple(sorted(bindings))


def _require_usr_merged_runtime() -> None:
    """Require the evaluator layout whose legacy runtime roots resolve into /usr."""
    usr = Path("/usr").resolve(strict=True)
    for path in (Path("/bin"), Path("/sbin"), Path("/lib"), Path("/lib64")):
        resolved = path.resolve(strict=True)
        if not path.is_symlink() or not resolved.is_relative_to(usr):
            raise SupervisorError("minimal proof runtime requires a merged-/usr host")


def build_systemd_run_argv(
    *,
    unit_name: str,
    argv: Sequence[str],
    cwd: Path,
    private_tmp: Path,
    profile: dict[str, Any],
    wall_seconds: int,
    environment: dict[str, str],
    inaccessible_paths: Sequence[Path] = (),
    read_only_runtime_files: Sequence[Path] = (),
    cpu_affinity: Sequence[int] = (),
    read_only_input: Path | None = None,
) -> list[str]:
    if SAFE_UNIT_RE.fullmatch(unit_name) is None:
        raise SupervisorError("invalid supervisor unit name")
    if not argv or any(not isinstance(token, str) or not token or "\0" in token for token in argv):
        raise SupervisorError("supervised command must be a non-empty typed argv")
    expected_environment = set(FIXED_ENVIRONMENT) | set(profile["environment_allowlist"])
    if set(environment) != expected_environment:
        raise SupervisorError("supervised environment does not match the bound allowlist")
    resolved_tmp = private_tmp.resolve(strict=True)
    if private_tmp.is_symlink() or not resolved_tmp.is_dir():
        raise SupervisorError("supervisor private tmp must be a real directory")
    resolved_shm = (private_tmp / "shm").resolve(strict=True)
    if (private_tmp / "shm").is_symlink() or not resolved_shm.is_dir():
        raise SupervisorError("supervisor private shared memory must be a real directory")
    dynamic_inaccessible = _inaccessible_path_list(
        inaccessible_paths,
        cwd=cwd,
        private_tmp=private_tmp,
    )
    runtime_binds = _read_only_runtime_bind_list(
        read_only_runtime_files, cwd=cwd, private_tmp=private_tmp,
    )
    if runtime_binds:
        _require_usr_merged_runtime()
    inaccessible = (
        "-/Users",
        "-/sys",
        "-/mnt",
        "-/media",
        "-/run/user",
        "-/usr/include",
        "-/usr/local",
        "-/usr/share",
        "-/usr/src",
        "-/var/lib/docker",
        "-/var/lib/containerd",
        "-/run/docker.sock",
        "-/var/run/docker.sock",
        "-/run/containerd/containerd.sock",
        "-/run/podman/podman.sock",
        *dynamic_inaccessible,
    )
    normalized_cpu_affinity = _normalized_cpu_affinity(cpu_affinity)
    input_bind = None
    if read_only_input is not None:
        if read_only_input.is_symlink():
            raise SupervisorError("supervised input must not be a symlink")
        source = read_only_input.resolve(strict=True)
        if ":" in str(source):
            raise SupervisorError("supervised input path contains a systemd bind delimiter")
        metadata = source.stat()
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_uid != os.geteuid()
            or metadata.st_nlink != 1
            or metadata.st_mode & 0o222
            or source.is_relative_to(cwd.resolve(strict=True))
            or source.is_relative_to(resolved_tmp)
            or SAFE_SYSTEMD_PATH_RE.fullmatch(str(source)) is None
        ):
            raise SupervisorError("supervised input is not an immutable evaluator file")
        input_bind = f"{source}:/run/pvfast-proof-input"
    command = [
        str(SYSTEMD_RUN_PATH),
        "--quiet",
        "--wait",
        "--pipe",
        f"--unit={unit_name}",
        "--service-type=exec",
        *_parent_unit_properties(),
        _systemd_property("KillMode", "control-group"),
        _systemd_property("SendSIGKILL", "yes"),
        _systemd_property("TimeoutStopSec", f"{profile['terminal_hold_seconds'] + 5}s"),
        _systemd_property(
            "ExecStopPost",
            f"{TERMINAL_HOLD_PATH} {profile['terminal_hold_seconds']}",
        ),
        _systemd_property("RuntimeMaxSec", f"{wall_seconds}s"),
        _systemd_property("User", profile["runtime_user"]),
        _systemd_property("Group", profile["runtime_group"]),
        _systemd_property("CPUAccounting", "yes"),
        _systemd_property("CPUQuota", f"{_cpu_quota_percent(profile)}%"),
        _systemd_property("MemoryAccounting", "yes"),
        _systemd_property("TasksAccounting", "yes"),
        _systemd_property("MemoryMax", profile["memory_bytes"]),
        _systemd_property("MemorySwapMax", profile["swap_bytes"]),
        _systemd_property("TasksMax", profile["pids_max"]),
        _systemd_property("LimitFSIZE", profile["workspace_bytes"]),
        _systemd_property("LimitNOFILE", 256),
        _systemd_property("WorkingDirectory", str(cwd.resolve(strict=True))),
        _systemd_property("ReadWritePaths", str(cwd.resolve(strict=True))),
        _systemd_property(
            "TemporaryFileSystem",
            "/:ro" if runtime_binds else "/boot:ro /etc:ro /opt:ro /srv:ro /var:ro",
        ),
        # ProtectSystem remounts the host root after TemporaryFileSystem=/ on
        # systemd 255. The proof path already has a read-only private root and
        # exact writable binds, so applying both would undo the stronger one.
        _systemd_property("ProtectSystem", "no" if runtime_binds else "strict"),
        _systemd_property("ProtectHome", "tmpfs"),
        _systemd_property("ProtectProc", "invisible"),
        _systemd_property("ProcSubset", "pid"),
        _systemd_property("BindPaths", f"{resolved_tmp}:/tmp"),
        _systemd_property("BindPaths", f"{resolved_shm}:/dev/shm"),
        _systemd_property("PrivateDevices", "yes"),
        _systemd_property("NoNewPrivileges", "yes"),
        _systemd_property("CapabilityBoundingSet", ""),
        _systemd_property("AmbientCapabilities", ""),
        _systemd_property("ProtectControlGroups", "yes"),
        _systemd_property("ProtectKernelModules", "yes"),
        _systemd_property("ProtectKernelTunables", "yes"),
        _systemd_property("ProtectKernelLogs", "yes"),
        _systemd_property("ProtectClock", "yes"),
        _systemd_property("ProtectHostname", "yes"),
        _systemd_property("RestrictNamespaces", "yes"),
        _systemd_property("RestrictSUIDSGID", "yes"),
        _systemd_property("RestrictRealtime", "yes"),
        _systemd_property("SystemCallArchitectures", "native"),
        _systemd_property("LockPersonality", "yes"),
        _systemd_property("RemoveIPC", "yes"),
        _systemd_property("UMask", "0077"),
        _systemd_property("InaccessiblePaths", " ".join(inaccessible)),
        _systemd_property(
            "RestrictAddressFamilies",
            "AF_UNIX" if profile["network_policy"] == "NO_NETWORK"
            else "AF_UNIX AF_INET AF_INET6",
        ),
    ]
    ld_cache = Path("/etc/ld.so.cache")
    if ld_cache.is_file():
        command.append(
            _systemd_property("BindReadOnlyPaths", f"{ld_cache}:{ld_cache}")
        )
    if input_bind is not None:
        command.append(_systemd_property("BindReadOnlyPaths", input_bind))
    if runtime_binds:
        resolved_cwd = cwd.resolve(strict=True)
        command.append(
            _systemd_property("BindPaths", f"{resolved_cwd}:{resolved_cwd}")
        )
    for runtime_bind in runtime_binds:
        command.append(_systemd_property("BindReadOnlyPaths", runtime_bind))
    if normalized_cpu_affinity:
        command.append(
            _systemd_property(
                "AllowedCPUs", ",".join(str(cpu) for cpu in normalized_cpu_affinity)
            )
        )
    if profile["network_policy"] == "NO_NETWORK":
        command.append(_systemd_property("PrivateNetwork", "yes"))
    for name in sorted(FIXED_ENVIRONMENT):
        command.append(f"--setenv={name}={FIXED_ENVIRONMENT[name]}")
    for name in profile["environment_allowlist"]:
        command.append(f"--setenv={name}")
    command.extend(["--", *argv])
    return command


def _systemctl(*args: str, timeout: float = 5.0, check: bool = True) -> subprocess.CompletedProcess[str]:
    completed = subprocess.run(
        [str(SYSTEMCTL_PATH), *args],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
        check=False,
        env={"LANG": "C", "LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"},
    )
    if check and completed.returncode != 0:
        raise SupervisorError(f"systemctl {args[0]} failed")
    return completed


def _show_properties(unit_name: str) -> dict[str, str]:
    names = (
        "LoadState",
        "ActiveState",
        "SubState",
        "Result",
        "MainPID",
        "ControlPID",
        "ExecMainPID",
        "ExecMainCode",
        "ExecMainStatus",
        "ExecMainStartTimestampMonotonic",
        "ExecMainExitTimestampMonotonic",
        "ControlGroup",
        "CPUUsageNSec",
        "MemoryPeak",
        "TasksCurrent",
    )
    command = ["show", unit_name, "--no-pager"]
    for name in names:
        command.extend(["--property", name])
    completed = _systemctl(*command)
    properties: dict[str, str] = {}
    for line in completed.stdout.splitlines():
        if "=" not in line:
            raise SupervisorError("systemctl show returned malformed output")
        name, value = line.split("=", 1)
        if name in properties:
            raise SupervisorError("systemctl show returned a duplicate property")
        properties[name] = value
    if set(properties) != set(names):
        raise SupervisorError("systemctl show omitted a required property")
    return properties


def _read_uint(path: Path) -> int:
    raw = path.read_text(encoding="ascii").strip()
    if not raw.isdigit():
        raise SupervisorError(f"invalid numeric cgroup fact: {path.name}")
    return int(raw)


def _read_keyed_uints(path: Path) -> dict[str, int]:
    values: dict[str, int] = {}
    for line in path.read_text(encoding="ascii").splitlines():
        fields = line.split()
        if len(fields) != 2 or not fields[1].isdigit() or fields[0] in values:
            raise SupervisorError(f"invalid keyed cgroup fact: {path.name}")
        values[fields[0]] = int(fields[1])
    return values


def _read_cpu_max(path: Path) -> tuple[int, int]:
    fields = path.read_text(encoding="ascii").strip().split()
    if (
        len(fields) != 2
        or fields[0] == "max"
        or not fields[0].isdigit()
        or not fields[1].isdigit()
        or int(fields[0]) <= 0
        or int(fields[1]) <= 0
    ):
        raise SupervisorError("invalid or unbounded cgroup CPU quota")
    return int(fields[0]), int(fields[1])


def _read_memory_faults(path: Path) -> dict[str, int]:
    """pgfault and pgmajfault from memory.stat, for diagnostics only: nothing when unreadable."""
    try:
        text = path.read_text(encoding="ascii")
    except (OSError, UnicodeDecodeError):
        return {}
    values: dict[str, int] = {}
    for line in text.splitlines():
        fields = line.split()
        if len(fields) == 2 and fields[0] in ("pgfault", "pgmajfault") and fields[1].isdigit():
            values[fields[0]] = int(fields[1])
    return values


def _cgroup_facts(cgroup_path: Path) -> dict[str, Any]:
    if not cgroup_path.is_dir() or cgroup_path.is_symlink():
        raise SupervisorError("supervisor cgroup is unavailable")
    cpu = _read_keyed_uints(cgroup_path / "cpu.stat")
    faults = _read_memory_faults(cgroup_path / "memory.stat")
    cpu_quota_usec, cpu_period_usec = _read_cpu_max(cgroup_path / "cpu.max")
    memory_events = _read_keyed_uints(cgroup_path / "memory.events")
    pids_events = _read_keyed_uints(cgroup_path / "pids.events")
    facts = {
        "cpu_usage_usec": cpu.get("usage_usec"),
        "cpu_nr_periods": cpu.get("nr_periods"),
        "cpu_nr_throttled": cpu.get("nr_throttled"),
        "cpu_throttled_usec": cpu.get("throttled_usec"),
        # User and kernel CPU, and page faults (pgfault counts the major ones too): where the
        # time went, reported to agents and never part of a decision.
        "cpu_user_usec": cpu.get("user_usec"),
        "cpu_system_usec": cpu.get("system_usec"),
        "memory_pgfault": faults.get("pgfault"),
        "memory_pgmajfault": faults.get("pgmajfault"),
        "cpu_quota_usec": cpu_quota_usec,
        "cpu_period_usec": cpu_period_usec,
        "memory_current": _read_uint(cgroup_path / "memory.current"),
        "memory_peak": _read_uint(cgroup_path / "memory.peak"),
        "memory_swap_current": _read_uint(cgroup_path / "memory.swap.current"),
        "pids_current": _read_uint(cgroup_path / "pids.current"),
        "memory_events": memory_events,
        "pids_events": pids_events,
        "cpuset_cpus_effective": (cgroup_path / "cpuset.cpus.effective")
        .read_text(encoding="ascii")
        .strip(),
    }
    if any(
        facts[name] is None
        for name in (
            "cpu_usage_usec",
            "cpu_nr_periods",
            "cpu_nr_throttled",
            "cpu_throttled_usec",
        )
    ):
        raise SupervisorError("cpu.stat is missing required accounting counters")
    return facts


def _resource_limit_status(
    facts: dict[str, Any], profile: dict[str, Any]
) -> SupervisorStatus | None:
    expected_quota_percent = _cpu_quota_percent(profile)
    if (
        type(facts.get("cpu_quota_usec")) is not int
        or type(facts.get("cpu_period_usec")) is not int
        or facts["cpu_quota_usec"] * 100
        != expected_quota_percent * facts["cpu_period_usec"]
    ):
        raise SupervisorError("cgroup CPU quota does not match the supervisor profile")
    if facts["cpu_usage_usec"] >= profile["aggregate_cpu_seconds"] * 1_000_000:
        return SupervisorStatus.CPU_LIMIT
    memory_events = facts["memory_events"]
    if (
        memory_events.get("max", 0) > 0
        or memory_events.get("oom", 0) > 0
        or memory_events.get("oom_kill", 0) > 0
        or memory_events.get("oom_group_kill", 0) > 0
        or facts["memory_swap_current"] > profile["swap_bytes"]
    ):
        return SupervisorStatus.MEMORY_LIMIT
    if facts["pids_events"].get("max", 0) > 0:
        return SupervisorStatus.PID_LIMIT
    return None


def _resolve_cgroup_path(control_group: str) -> Path:
    if not control_group.startswith("/") or ".." in Path(control_group).parts:
        raise SupervisorError("systemd returned an invalid cgroup path")
    candidate = (CGROUP_ROOT / control_group.lstrip("/")).resolve(strict=True)
    root = CGROUP_ROOT.resolve(strict=True)
    try:
        candidate.relative_to(root)
    except ValueError as exc:
        raise SupervisorError("systemd cgroup escaped the unified hierarchy") from exc
    return candidate


def _kill_unit(unit_name: str) -> None:
    for operation in (
        ("kill", "--kill-whom=all", "--signal=SIGKILL", unit_name),
        ("stop", "--no-block", unit_name),
        # Stopping a service starts ExecStopPost. Kill once more after the
        # nonblocking stop request so the bounded accounting hold cannot delay
        # teardown after the supervisor has already captured terminal facts.
        ("kill", "--kill-whom=all", "--signal=SIGKILL", unit_name),
    ):
        try:
            _systemctl(*operation, check=False)
        except (OSError, subprocess.SubprocessError):
            # Absence verification, not an optimistic command result, decides
            # whether teardown succeeded.
            continue


def _cleanup_unit(unit_name: str, cgroup_path: Path | None) -> bool:
    _kill_unit(unit_name)
    try:
        _systemctl("reset-failed", unit_name, check=False)
    except (OSError, subprocess.SubprocessError):
        return False
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        try:
            completed = _systemctl(
                "show", unit_name, "--property", "LoadState", "--value", check=False
            )
        except (OSError, subprocess.SubprocessError):
            return False
        unit_absent = completed.returncode != 0 or completed.stdout.strip() == "not-found"
        cgroup_absent = cgroup_path is None or not cgroup_path.exists()
        if unit_absent and cgroup_absent:
            return True
        time.sleep(0.05)
    return False


def _wait_for_launcher(process: subprocess.Popen[bytes]) -> tuple[int, bool]:
    """Bound launcher teardown; the systemd service is verified separately."""
    try:
        return process.wait(timeout=10), True
    except subprocess.TimeoutExpired:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except OSError:
            return process.returncode if process.returncode is not None else 124, False
        try:
            return process.wait(timeout=5), True
        except subprocess.TimeoutExpired:
            return process.returncode if process.returncode is not None else 124, False


def _workspace_status(workspace_root: Path, profile: dict[str, Any]) -> tuple[int, int, bool]:
    used_bytes, used_inodes = _workspace_usage(workspace_root)
    facts = os.statvfs(workspace_root)
    exceeded = (
        used_bytes > profile["workspace_bytes"]
        or used_inodes > profile["workspace_inodes"]
        # tmpfs can retain one bookkeeping block/inode after a write receives
        # ENOSPC. Treat that terminal state as exhausted rather than clean.
        or facts.f_bavail <= 1
        or facts.f_favail <= 1
    )
    return used_bytes, used_inodes, exceeded


def run_systemd_supervised(
    argv: Sequence[str],
    *,
    cwd: Path,
    workspace_root: Path,
    prompt: str,
    unit_name: str,
    wall_seconds: int,
    max_output_bytes: int,
    profile: dict[str, Any],
    inaccessible_paths: Sequence[Path] = (),
) -> SupervisorProcessResult:
    profile = validate_supervisor_profile(
        profile,
        wall_seconds=wall_seconds,
        max_output_bytes=max_output_bytes,
    )
    profile_digest = supervisor_profile_digest(profile)
    start = time.monotonic()
    base_evidence: dict[str, Any] = {
        "schema_version": SUPERVISOR_SCHEMA_VERSION,
        "profile_id": profile["profile_id"],
        "profile_digest": profile_digest,
        "kind": profile["kind"],
        "truth_label": profile["truth_label"],
        "network_policy": profile["network_policy"],
        "teardown_policy": profile["teardown_policy"],
        "environment_names": sorted(
            set(FIXED_ENVIRONMENT) | set(profile["environment_allowlist"])
        ),
        "supported": False,
        "cleanup_verified": False,
        "tools": None,
        "workspace": None,
        "cgroup": None,
        "terminal": None,
        "accounting_started": False,
        "diagnostic": None,
    }
    private_tmp: Path | None = None
    if platform.system() != "Linux":
        return SupervisorProcessResult(
            b"",
            b"",
            0.0,
            125,
            SupervisorStatus.UNSUPPORTED,
            base_evidence,
        )
    try:
        if os.geteuid() != 0:
            raise SupervisorError("the systemd supervisor must run as root")
        _runtime_ids(profile)
        if not (CGROUP_ROOT / "cgroup.controllers").is_file():
            raise SupervisorError("cgroup v2 is unavailable")
        if not Path("/run/systemd/system").is_dir():
            raise SupervisorError("systemd system manager is unavailable")
        tools = supervisor_executable_identity()
        if tools != profile["launcher_identity"]:
            raise SupervisorError("supervisor launcher identity does not match the plan")
        workspace = _verify_workspace_volume(workspace_root, profile)
        resolved_cwd = cwd.resolve(strict=True)
        if not resolved_cwd.is_relative_to(workspace_root.resolve(strict=True)):
            raise SupervisorError("agent worktree is outside the supervised workspace volume")
        workspace["ownership"] = prepare_supervised_workspace(
            resolved_cwd, workspace_root=workspace_root, profile=profile
        )
        private_tmp = _prepare_private_tmp(
            workspace_root=workspace_root, unit_name=unit_name, profile=profile
        )
        environment = _clean_supervised_environment(profile)
        base_evidence.update({"supported": True, "tools": tools, "workspace": workspace})
        systemd_argv = build_systemd_run_argv(
            unit_name=unit_name,
            argv=argv,
            cwd=resolved_cwd,
            private_tmp=private_tmp,
            profile=profile,
            wall_seconds=wall_seconds,
            environment=environment,
            inaccessible_paths=inaccessible_paths,
        )
    except (OSError, SupervisorError) as exc:
        cleanup_failed = private_tmp is not None and not _cleanup_private_tmp(private_tmp)
        base_evidence["diagnostic"] = str(exc)[:500]
        if cleanup_failed:
            base_evidence["supported"] = True
        return SupervisorProcessResult(
            b"",
            b"",
            round(time.monotonic() - start, 6),
            125,
            SupervisorStatus.CLEANUP_FAILED if cleanup_failed else SupervisorStatus.UNSUPPORTED,
            base_evidence,
        )

    output = bytearray()
    error_output = bytearray()
    output_lock = threading.Lock()
    stdout_exceeded = threading.Event()
    stderr_exceeded = threading.Event()
    stream_failed = threading.Event()
    prompt_failed = threading.Event()
    launcher_environment = {
        "LANG": "C",
        "LC_ALL": "C",
        "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
        **{
            name: environment[name]
            for name in profile["environment_allowlist"]
        },
    }
    try:
        process = subprocess.Popen(
            systemd_argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
            env=launcher_environment,
        )
    except OSError as exc:
        cleanup_failed = private_tmp is not None and not _cleanup_private_tmp(private_tmp)
        if not cleanup_failed:
            base_evidence["supported"] = False
        base_evidence["diagnostic"] = str(exc)[:500]
        return SupervisorProcessResult(
            b"",
            b"",
            round(time.monotonic() - start, 6),
            125,
            SupervisorStatus.CLEANUP_FAILED if cleanup_failed else SupervisorStatus.UNSUPPORTED,
            base_evidence,
        )
    assert process.stdin is not None and process.stdout is not None and process.stderr is not None

    def drain(handle: Any, destination: bytearray, ceiling: int, exceeded: threading.Event) -> None:
        while True:
            with output_lock:
                read_size = min(65_536, max(1, ceiling - len(destination) + 1))
            try:
                chunk = os.read(handle.fileno(), read_size)
            except OSError:
                stream_failed.set()
                return
            if not chunk:
                return
            with output_lock:
                remaining = ceiling - len(destination)
                destination.extend(chunk[: max(0, remaining)])
                if len(chunk) > remaining:
                    exceeded.set()

    def write_prompt() -> None:
        try:
            process.stdin.write(prompt.encode("utf-8"))
            process.stdin.close()
        except (BrokenPipeError, OSError):
            prompt_failed.set()

    stdout_reader = threading.Thread(
        target=drain,
        args=(process.stdout, output, profile["stdout_bytes"], stdout_exceeded),
        daemon=True,
    )
    stderr_reader = threading.Thread(
        target=drain,
        args=(process.stderr, error_output, profile["stderr_bytes"], stderr_exceeded),
        daemon=True,
    )
    prompt_writer = threading.Thread(target=write_prompt, daemon=True)
    stdout_reader.start()
    stderr_reader.start()
    prompt_writer.start()

    cgroup_path: Path | None = None
    cgroup_missing_since: float | None = None
    last_facts: dict[str, Any] | None = None
    status: SupervisorStatus | None = None
    accounting_started = False
    deadline = start + wall_seconds
    accounting_start_deadline = min(deadline, start + 1.0)
    while process.poll() is None:
        if stdout_exceeded.is_set():
            status = SupervisorStatus.STDOUT_LIMIT
        elif stderr_exceeded.is_set():
            status = SupervisorStatus.STDERR_LIMIT
        elif stream_failed.is_set():
            status = SupervisorStatus.ACCOUNTING_FAILED
        elif time.monotonic() >= deadline:
            status = SupervisorStatus.TIMED_OUT
        try:
            properties = _show_properties(unit_name)
            control_group = properties["ControlGroup"]
            if control_group:
                candidate_path = _resolve_cgroup_path(control_group)
                if cgroup_path is None:
                    cgroup_path = candidate_path
                elif cgroup_path != candidate_path:
                    raise SupervisorError("supervisor cgroup identity changed during execution")
                facts = _cgroup_facts(cgroup_path)
                cgroup_missing_since = None
                accounting_started = True
                last_facts = facts
                limit_status = _resource_limit_status(facts, profile)
                if limit_status is not None:
                    status = limit_status
                if properties["SubState"] == "stop-post" and status is None:
                    if (
                        properties["ExecMainCode"] != "1"
                        or not properties["ExecMainStatus"].isdigit()
                    ):
                        raise SupervisorError(
                            "supervisor returned an invalid terminal main-process status"
                        )
                    status = (
                        SupervisorStatus.COMPLETED
                        if int(properties["ExecMainStatus"]) == 0
                        else SupervisorStatus.NONZERO_EXIT
                    )
            elif properties["SubState"] == "stop-post":
                raise SupervisorError("terminal accounting hold has no cgroup")
            elif accounting_started:
                # systemd can collect a successful transient unit just before
                # `systemd-run --wait` exits. Accept only that short handoff;
                # a launcher that remains alive without its cgroup is fatal.
                if cgroup_missing_since is None:
                    cgroup_missing_since = time.monotonic()
                elif time.monotonic() - cgroup_missing_since >= 1.0:
                    raise SupervisorError(
                        "supervisor cgroup disappeared before launcher completion"
                    )
            used_bytes, used_inodes, workspace_exceeded = _workspace_status(
                workspace_root, profile
            )
            if workspace_exceeded:
                status = SupervisorStatus.WORKSPACE_LIMIT
            base_evidence["workspace"] = {
                **workspace,
                "terminal_used_bytes": used_bytes,
                "terminal_used_inodes": used_inodes,
            }
        except (OSError, SupervisorError, subprocess.SubprocessError):
            if accounting_started or time.monotonic() >= accounting_start_deadline:
                status = SupervisorStatus.ACCOUNTING_FAILED
        if status is not None:
            _kill_unit(unit_name)
            break
        time.sleep(0.05)

    returncode, launcher_cleanup_verified = _wait_for_launcher(process)
    prompt_writer.join(timeout=5)
    stdout_reader.join(timeout=5)
    stderr_reader.join(timeout=5)
    if prompt_writer.is_alive() or stdout_reader.is_alive() or stderr_reader.is_alive():
        status = SupervisorStatus.CLEANUP_FAILED
        _kill_unit(unit_name)
    elif stream_failed.is_set():
        status = SupervisorStatus.ACCOUNTING_FAILED
    if status in {
        None,
        SupervisorStatus.COMPLETED,
        SupervisorStatus.NONZERO_EXIT,
    }:
        if stdout_exceeded.is_set():
            status = SupervisorStatus.STDOUT_LIMIT
        elif stderr_exceeded.is_set():
            status = SupervisorStatus.STDERR_LIMIT
        elif prompt_failed.is_set():
            status = SupervisorStatus.PROMPT_DELIVERY_FAILED
        elif status is not None:
            pass
        elif returncode != 0:
            status = SupervisorStatus.NONZERO_EXIT
        else:
            status = SupervisorStatus.COMPLETED
    try:
        properties = _show_properties(unit_name)
        if properties["ControlGroup"]:
            cgroup_path = _resolve_cgroup_path(properties["ControlGroup"])
            last_facts = _cgroup_facts(cgroup_path)
            accounting_started = True
        if properties["Result"] == "oom-kill":
            status = SupervisorStatus.MEMORY_LIMIT
        if last_facts is not None and status in {
            SupervisorStatus.COMPLETED,
            SupervisorStatus.NONZERO_EXIT,
        }:
            limit_status = _resource_limit_status(last_facts, profile)
            if limit_status is not None:
                status = limit_status
        base_evidence["terminal"] = properties
        base_evidence["cgroup"] = last_facts
    except (OSError, SupervisorError, subprocess.SubprocessError):
        status = SupervisorStatus.ACCOUNTING_FAILED
    base_evidence["accounting_started"] = accounting_started
    # Once systemd-run has launched, every outcome needs evidence that the
    # transient cgroup existed. A fast nonzero exit is not proof that the
    # process ever crossed the supervised boundary, and output/timeout facts
    # are equally untrustworthy without aggregate accounting.
    if not accounting_started:
        status = SupervisorStatus.ACCOUNTING_FAILED
    try:
        used_bytes, used_inodes, workspace_exceeded = _workspace_status(
            workspace_root, profile
        )
        base_evidence["workspace"] = {
            **workspace,
            "terminal_used_bytes": used_bytes,
            "terminal_used_inodes": used_inodes,
        }
        if workspace_exceeded and status in {
            SupervisorStatus.COMPLETED,
            SupervisorStatus.NONZERO_EXIT,
        }:
            status = SupervisorStatus.WORKSPACE_LIMIT
    except (OSError, SupervisorError):
        status = SupervisorStatus.ACCOUNTING_FAILED
    unit_cleanup_verified = _cleanup_unit(unit_name, cgroup_path)
    tmp_cleanup_verified = unit_cleanup_verified and _cleanup_private_tmp(private_tmp)
    cleanup_verified = (
        launcher_cleanup_verified and unit_cleanup_verified and tmp_cleanup_verified
    )
    base_evidence["cleanup_verified"] = cleanup_verified
    if not cleanup_verified:
        status = SupervisorStatus.CLEANUP_FAILED
    for handle in (process.stdin, process.stdout, process.stderr):
        try:
            handle.close()
        except OSError:
            pass
    return SupervisorProcessResult(
        stdout=bytes(output),
        stderr=bytes(error_output),
        duration_seconds=round(time.monotonic() - start, 6),
        returncode=returncode,
        status=status,
        evidence=base_evidence,
    )

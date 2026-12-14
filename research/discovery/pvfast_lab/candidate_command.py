"""Credential-free systemd boundary for candidate-derived commands."""
from __future__ import annotations

import grp
import os
import pwd
import re
import stat
import subprocess
from pathlib import Path
from typing import Sequence

from .core import CommandResult, InfrastructureError, run_command


SYSTEMD_RUN = Path("/usr/bin/systemd-run")
SYSTEMCTL = Path("/usr/bin/systemctl")
SAFE_UNIT_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,95}$")
SAFE_ENV_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,63}$")
SAFE_PARENT_UNIT_RE = re.compile(r"^[a-z0-9][a-z0-9_.@:-]{0,126}\.service$")
PARENT_UNIT_ENV = "PVFAST_EVALUATOR_PARENT_UNIT"
MAX_BUILD_FILE_BYTES = 16 * 1024 * 1024 * 1024
MAX_BUILD_WORKSPACE_BYTES = 24 * 1024 * 1024 * 1024
MAX_BUILD_WORKSPACE_INODES = 1_000_000
MAX_BUILD_MEMORY_BYTES = 48 * 1024 * 1024 * 1024
MAX_BUILD_TASKS = 4096
CANDIDATE_USER = "pvfast-candidate"
CANDIDATE_GROUP = "pvfast-candidate"
CLD_EXITED = 1
CLD_KILLED = 2
SYSTEMD_RESERVED_EXIT_MIN = 200


def _property(name: str, value: str | int) -> str:
    rendered = str(value)
    if not name or any(char in rendered for char in "\n\r\0"):
        raise InfrastructureError("candidate containment property is invalid")
    return f"--property={name}={rendered}"


def _parent_unit_properties() -> list[str]:
    parent = os.environ.get(PARENT_UNIT_ENV)
    if parent is None:
        return []
    if SAFE_PARENT_UNIT_RE.fullmatch(parent) is None:
        raise InfrastructureError("candidate containment parent unit is invalid")
    return [_property("BindsTo", parent), _property("After", parent)]


def _owned_directory(path: Path, uid: int) -> Path:
    if path.is_symlink():
        raise InfrastructureError("candidate writable directory is not evaluator-owned")
    resolved = path.resolve(strict=True)
    metadata = resolved.stat()
    if (
        not resolved.is_dir()
        or metadata.st_uid not in {os.geteuid(), uid}
        or metadata.st_mode & 0o077
    ):
        raise InfrastructureError("candidate writable directory is not evaluator-owned")
    return resolved


def _prepare_writable(path: Path, uid: int, gid: int) -> Path:
    resolved = _owned_directory(path, uid)
    os.chown(resolved, uid, gid)
    os.chmod(resolved, 0o700)
    return resolved


def _readonly_source_entries(path: Path) -> tuple[Path, list[tuple[Path, int]]]:
    if path.is_symlink():
        raise InfrastructureError("candidate source contains an unsafe filesystem object")
    source = path.resolve(strict=True)
    root = source.stat()
    if not source.is_dir() or root.st_uid != os.geteuid() or root.st_mode & 0o022:
        raise InfrastructureError("candidate source contains an unsafe filesystem object")
    device = root.st_dev
    entries = []
    # Validate the whole tree before changing permissions. The attempt parent
    # remains private and candidate processes see only a read-only guest bind.
    for entry in (source, *source.rglob("*")):
        metadata = entry.lstat()
        directory = stat.S_ISDIR(metadata.st_mode)
        regular = stat.S_ISREG(metadata.st_mode)
        if (
            metadata.st_uid != os.geteuid()
            or metadata.st_dev != device
            or metadata.st_mode & 0o022
            or not (directory or regular)
            or (regular and metadata.st_nlink != 1)
        ):
            raise InfrastructureError("candidate source contains an unsafe filesystem object")
        mode = 0o555 if directory or metadata.st_mode & 0o111 else 0o444
        entries.append((entry, mode))
    return source, entries


def _prepare_readonly_source(path: Path) -> Path:
    """Prepare the owned source bind before its content identity is recorded."""
    source, entries = _readonly_source_entries(path)
    for entry, mode in entries:
        entry.chmod(mode)
    return source


def _verify_readonly_source(path: Path) -> Path:
    source, entries = _readonly_source_entries(path)
    if any(stat.S_IMODE(entry.lstat().st_mode) != mode for entry, mode in entries):
        raise InfrastructureError("candidate source read-only modes changed")
    return source


def _verify_aggregate_root(path: Path) -> Path:
    """Require one dedicated tmpfs whose capacity bounds the whole attempt."""
    if path.is_symlink():
        raise InfrastructureError("candidate aggregate workspace is not a dedicated tmpfs")
    resolved = path.resolve(strict=True)
    if not resolved.is_dir() or not resolved.is_mount():
        raise InfrastructureError("candidate aggregate workspace is not a dedicated tmpfs")
    try:
        records = Path("/proc/self/mountinfo").read_text(encoding="ascii").splitlines()
    except OSError as exc:
        raise InfrastructureError("candidate aggregate workspace mount is unavailable") from exc
    mount_type = None
    for record in records:
        fields = record.split()
        if "-" not in fields or len(fields) < 10:
            continue
        separator = fields.index("-")
        mount_point = fields[4]
        for escaped, decoded in (
            ("\\040", " "), ("\\011", "\t"), ("\\012", "\n"), ("\\134", "\\")
        ):
            mount_point = mount_point.replace(escaped, decoded)
        if Path(mount_point) == resolved and separator + 1 < len(fields):
            mount_type = fields[separator + 1]
            break
    facts = os.statvfs(resolved)
    if (
        mount_type != "tmpfs"
        or facts.f_frsize <= 0
        or facts.f_blocks * facts.f_frsize > MAX_BUILD_WORKSPACE_BYTES
        or facts.f_files <= 0
        or facts.f_files > MAX_BUILD_WORKSPACE_INODES
    ):
        raise InfrastructureError("candidate aggregate workspace is not a bounded tmpfs")
    return resolved


def _map_path(value: str, mappings: Sequence[tuple[Path, Path]]) -> str:
    for source, destination in mappings:
        source_text = str(source)
        if value == source_text:
            return str(destination)
        if value.startswith(f"{source_text}/"):
            return f"{destination}{value[len(source_text):]}"
        marker = f"={source_text}"
        if marker in value:
            prefix, suffix = value.split("=", 1)
            if suffix == source_text or suffix.startswith(f"{source_text}/"):
                return f"{prefix}={destination}{suffix[len(source_text):]}"
    return value


def _prepare_readonly_caches(
    cargo_home: Path, guest_cache_root: Path
) -> list[tuple[Path, Path]]:
    mounts: list[tuple[Path, Path]] = []
    for name in ("registry", "git"):
        link = cargo_home / name
        if not link.is_symlink():
            continue
        source = link.resolve(strict=True)
        metadata = source.stat()
        if not source.is_dir() or metadata.st_mode & 0o022:
            raise InfrastructureError("candidate dependency cache is not immutable")
        destination = guest_cache_root / name
        link.unlink()
        link.symlink_to(destination, target_is_directory=True)
        mounts.append((source, destination))
    return mounts


def _verify_readonly_caches(
    cargo_home: Path, mounts: Sequence[tuple[Path, Path]]
) -> None:
    expected = {destination.name: (source, destination) for source, destination in mounts}
    for name in ("registry", "git"):
        link = cargo_home / name
        if name not in expected:
            if link.is_symlink():
                raise InfrastructureError("candidate dependency cache identity changed")
            continue
        source, destination = expected[name]
        if not link.is_symlink() or link.readlink() != destination:
            raise InfrastructureError("candidate dependency cache identity changed")
        metadata = source.stat()
        if not source.is_dir() or metadata.st_mode & 0o022:
            raise InfrastructureError("candidate dependency cache identity changed")


def _systemctl(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(SYSTEMCTL), *args],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=10,
        check=False,
        env={"LANG": "C", "LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"},
    )


def _service_runtime_expired(facts: dict[str, str]) -> bool:
    """Return true only when an established service hit RuntimeMaxSec."""
    try:
        started = int(facts["ExecMainStartTimestampMonotonic"])
        exited = int(facts["ExecMainExitTimestampMonotonic"])
        code = int(facts["ExecMainCode"])
        status = int(facts["ExecMainStatus"])
    except (KeyError, ValueError):
        return False
    return (
        facts.get("Result") == "timeout"
        and started > 0
        and exited >= started
        and code == CLD_KILLED
        and status in {9, 15}
    )


def _contained_returncode(result: CommandResult, facts: dict[str, str]) -> int:
    """Return only a command-owned exit status, never a systemd launch failure."""
    if result.timed_out:
        raise InfrastructureError("candidate containment launcher timed out")
    if result.output_exceeded or _service_runtime_expired(facts):
        return result.returncode
    try:
        code = int(facts["ExecMainCode"])
        status = int(facts["ExecMainStatus"])
    except (KeyError, ValueError) as exc:
        raise InfrastructureError("candidate containment exit status is unavailable") from exc
    service_result = facts.get("Result")
    if service_result == "success" and code == CLD_EXITED and status == 0:
        if result.returncode != 0:
            raise InfrastructureError("candidate containment wrapper disagrees with the service")
        return 0
    # Some systemd versions collect a successful transient unit as soon as
    # `systemd-run --wait` returns. `systemctl show` then reports the empty
    # not-loaded defaults even though the wrapper retained the command's exit
    # status. A nonzero service remains loaded on the evaluator, so only an
    # independently successful wrapper may use this path; every other
    # collected-unit result remains infrastructure failure.
    collected = (
        service_result == "success"
        and code == 0
        and status == 0
        and facts.get("ExecMainStartTimestampMonotonic") == "0"
        and facts.get("ExecMainExitTimestampMonotonic") == "0"
    )
    if collected and result.returncode == 0:
        return 0
    if service_result == "exit-code" and code == CLD_EXITED and 0 < status < SYSTEMD_RESERVED_EXIT_MIN:
        return status
    raise InfrastructureError("candidate containment failed before command completion")


class CandidateCommandSandbox:
    """Run candidate-derived checks without dispatcher credentials or write authority."""

    def __init__(
        self,
        *,
        unit_prefix: str,
        canonical_source: Path,
        aggregate_root: Path,
        evaluator_state: Sequence[Path],
    ) -> None:
        if not SAFE_UNIT_RE.fullmatch(unit_prefix):
            raise InfrastructureError("candidate containment unit prefix is invalid")
        self.unit_prefix = unit_prefix
        self.canonical_source = canonical_source.resolve(strict=True)
        self.aggregate_root = aggregate_root
        self.evaluator_state = tuple(path.resolve(strict=False) for path in evaluator_state)
        self.command_index = 0
        self.cargo_home: Path | None = None
        self.cache_mounts: tuple[tuple[Path, Path], ...] = ()
        self.prepared_sources: set[Path] = set()

    def prepare_source(self, source: Path) -> None:
        self.prepared_sources.add(_prepare_readonly_source(source))

    def __call__(
        self,
        argv: Sequence[str],
        *,
        cwd: Path,
        env: dict[str, str],
        timeout_seconds: int,
        max_log_bytes: int,
        log_path: Path,
    ) -> CommandResult:
        if os.geteuid() != 0:
            raise InfrastructureError("candidate containment requires evaluator root")
        if not SYSTEMD_RUN.is_file() or not SYSTEMCTL.is_file():
            raise InfrastructureError("candidate containment tools are unavailable")
        try:
            runtime = pwd.getpwnam(CANDIDATE_USER)
            runtime_group = grp.getgrnam(CANDIDATE_GROUP)
        except KeyError as exc:
            raise InfrastructureError("candidate containment identity is unavailable") from exc

        input_cwd = cwd.absolute()
        resolved_cwd = cwd.resolve(strict=True)
        target_text = env.get("CARGO_TARGET_DIR")
        cargo_home_text = env.get("CARGO_HOME")
        if not target_text or not cargo_home_text:
            raise InfrastructureError("candidate containment directories are missing")
        input_target = Path(target_text).absolute()
        input_cargo_home = Path(cargo_home_text).absolute()
        if not Path(target_text).is_absolute() or not Path(cargo_home_text).is_absolute():
            raise InfrastructureError("candidate containment directories are invalid")
        input_target.mkdir(parents=True, exist_ok=True, mode=0o700)
        target = _owned_directory(input_target, runtime.pw_uid)
        cargo_home = _owned_directory(input_cargo_home, runtime.pw_uid)
        aggregate_root = _verify_aggregate_root(self.aggregate_root)
        workspace = target.parent.resolve(strict=True)
        if (
            workspace.parent != aggregate_root
            or cargo_home.parent != workspace
            or not resolved_cwd.is_relative_to(workspace)
            or resolved_cwd.is_relative_to(target)
            or resolved_cwd.is_relative_to(cargo_home)
            or target.is_relative_to(resolved_cwd)
            or cargo_home.is_relative_to(resolved_cwd)
        ):
            raise InfrastructureError("candidate command escaped its attempt workspace")
        source_root = resolved_cwd
        while source_root.parent != workspace:
            if source_root == workspace or workspace not in source_root.parents:
                raise InfrastructureError("candidate source escaped its attempt workspace")
            source_root = source_root.parent
        if source_root in {target, cargo_home}:
            raise InfrastructureError("candidate source overlaps a writable directory")
        if source_root not in self.prepared_sources:
            raise InfrastructureError("candidate source was not prepared before identity capture")
        source_root = _verify_readonly_source(source_root)
        target = _prepare_writable(target, runtime.pw_uid, runtime_group.gr_gid)
        cargo_home = _prepare_writable(
            cargo_home, runtime.pw_uid, runtime_group.gr_gid
        )
        private_tmp = workspace / "candidate-tmp"
        private_tmp.mkdir(mode=0o700, exist_ok=True)
        private_tmp = _prepare_writable(
            private_tmp, runtime.pw_uid, runtime_group.gr_gid
        )

        guest_root = Path("/run/pvfast-candidate")
        guest_source = guest_root / "source"
        guest_cwd = guest_source / resolved_cwd.relative_to(source_root)
        guest_target = guest_root / "target"
        guest_cargo_home = guest_root / "cargo-home"
        if self.cargo_home is None:
            self.cargo_home = cargo_home
            self.cache_mounts = tuple(
                _prepare_readonly_caches(cargo_home, guest_root / "cache")
            )
        elif self.cargo_home != cargo_home:
            raise InfrastructureError("candidate Cargo home identity changed")
        else:
            _verify_readonly_caches(cargo_home, self.cache_mounts)
        self.command_index += 1
        unit = f"{self.unit_prefix}-{self.command_index}"
        if not SAFE_UNIT_RE.fullmatch(unit):
            raise InfrastructureError("candidate containment unit name is invalid")
        mappings = tuple(dict.fromkeys((
            (input_cwd, guest_cwd),
            (resolved_cwd, guest_cwd),
            (source_root, guest_source),
            (input_target, guest_target),
            (target, guest_target),
            (input_cargo_home, guest_cargo_home),
            (cargo_home, guest_cargo_home),
        )))
        mapped_argv = [_map_path(str(value), mappings) for value in argv]
        systemd_argv = [
            str(SYSTEMD_RUN),
            "--quiet",
            "--wait",
            "--pipe",
            f"--unit={unit}",
            "--service-type=exec",
            *_parent_unit_properties(),
            _property("KillMode", "control-group"),
            _property("SendSIGKILL", "yes"),
            _property("TimeoutStopSec", "5s"),
            _property("RuntimeMaxSec", f"{timeout_seconds}s"),
            _property("User", runtime.pw_name),
            _property("Group", runtime_group.gr_name),
            _property("WorkingDirectory", guest_cwd),
            _property(
                "BindReadOnlyPaths",
                " ".join((
                    f"{source_root}:{guest_source}",
                    *(f"{source}:{destination}" for source, destination in self.cache_mounts),
                )),
            ),
            _property(
                "BindPaths",
                " ".join((
                    f"{target}:{guest_target}",
                    f"{cargo_home}:{guest_cargo_home}",
                    f"{private_tmp}:/tmp",
                    f"{private_tmp}:/var/tmp",
                )),
            ),
            _property("ReadOnlyPaths", guest_source),
            _property("ReadWritePaths", f"{guest_target} {guest_cargo_home}"),
            _property("InaccessiblePaths", " ".join(
                (str(self.canonical_source), *(f"-{path}" for path in self.evaluator_state))
            )),
            _property("ProtectSystem", "strict"),
            _property("ProtectHome", "tmpfs"),
            _property("ProtectProc", "invisible"),
            _property("ProcSubset", "pid"),
            _property("PrivateDevices", "yes"),
            _property("PrivateNetwork", "yes"),
            _property("NoNewPrivileges", "yes"),
            _property("CapabilityBoundingSet", ""),
            _property("AmbientCapabilities", ""),
            _property("ProtectControlGroups", "yes"),
            _property("ProtectKernelModules", "yes"),
            _property("ProtectKernelTunables", "yes"),
            _property("ProtectKernelLogs", "yes"),
            _property("ProtectClock", "yes"),
            _property("ProtectHostname", "yes"),
            _property("RestrictNamespaces", "yes"),
            _property("RestrictSUIDSGID", "yes"),
            _property("RestrictRealtime", "yes"),
            _property("SystemCallArchitectures", "native"),
            _property("LockPersonality", "yes"),
            _property("RemoveIPC", "yes"),
            _property("RestrictAddressFamilies", "AF_UNIX"),
            _property("MemoryMax", MAX_BUILD_MEMORY_BYTES),
            _property("TasksMax", MAX_BUILD_TASKS),
            _property("LimitFSIZE", MAX_BUILD_FILE_BYTES),
            _property("LimitNOFILE", 1024),
            _property("UMask", "0077"),
        ]
        service_env = {
            **env,
            "CARGO_HOME": str(guest_cargo_home),
            "CARGO_TARGET_DIR": str(guest_target),
            "HOME": str(guest_cargo_home),
            "TMPDIR": "/tmp",
            "LOGNAME": runtime.pw_name,
            "USER": runtime.pw_name,
        }
        for name, value in sorted(service_env.items()):
            if not SAFE_ENV_RE.fullmatch(name) or any(char in value for char in "\n\r\0"):
                raise InfrastructureError("candidate command environment is invalid")
            systemd_argv.append(f"--setenv={name}={_map_path(value, mappings)}")
        systemd_argv.extend(["--", *mapped_argv])

        result: CommandResult | None = None
        try:
            result = run_command(
                systemd_argv,
                cwd=workspace,
                env={"LANG": "C", "LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"},
                timeout_seconds=timeout_seconds + 15,
                max_log_bytes=max_log_bytes,
                log_path=log_path,
            )
        finally:
            _systemctl("kill", "--kill-whom=all", "--signal=SIGKILL", unit)
            _systemctl("stop", unit)
            state = _systemctl(
                "show",
                "--property=ActiveState,SubState,MainPID,Result,ExecMainCode,ExecMainStatus,"
                "ExecMainStartTimestampMonotonic,ExecMainExitTimestampMonotonic",
                unit,
            )
            _systemctl("reset-failed", unit)
            if state.returncode != 0:
                raise InfrastructureError("candidate containment cleanup could not be verified")
            facts = dict(
                line.split("=", 1)
                for line in state.stdout.splitlines()
                if "=" in line
            )
            if facts.get("ActiveState") not in {"inactive", "failed"} or facts.get("MainPID") != "0":
                raise InfrastructureError("candidate containment cleanup failed")
        if result is None:
            raise InfrastructureError("candidate containment produced no result")
        runtime_expired = _service_runtime_expired(facts)
        returncode = _contained_returncode(result, facts)
        return CommandResult(
            argv=list(argv),
            returncode=returncode,
            duration_seconds=result.duration_seconds,
            timed_out=runtime_expired,
            output_exceeded=result.output_exceeded,
            log_path=result.log_path,
            output_tail=result.output_tail,
        )

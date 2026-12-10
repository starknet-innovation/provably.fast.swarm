from __future__ import annotations

import base64
import contextlib
import fcntl
import hashlib
import hmac
import json
import os
import random
import re
import selectors
import signal
import shutil
import stat
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

from .campaign_freeze import (
    CALIBRATION_RUNNER_FILES,
    require_linux_x86_activation,
    validate_frozen_linux_x86_campaign,
)
from .core import (
    ORACLE_RUNNER_IDENTITY_FILES,
    canonical_json_bytes,
    classify_paths,
    clean_environment,
    edit_policy_digest,
    sha256_bytes,
    source_file_set_identity,
    selected_cargo_identity,
    selected_rustc_identity,
    verify_source,
)
from .evaluator_artifacts import (
    MAX_PRIVATE_ARTIFACT_COUNT,
    MAX_PRIVATE_ARTIFACT_TOTAL_BYTES,
    private_artifact_limit,
    require_campaign_evidence_capacity,
)


MAX_RESPONSE_BYTES = 2 * 1024 * 1024
# An internal claim carries the patch as base64: a patch at the intake limit (1.5 MiB,
# internal_source_policy.MAX_PATCH_BYTES) is exactly 2 MiB encoded, before up to 1,200
# changed paths of 512 characters and the job's fields. 3 MiB holds the largest claim.
MAX_API_RESPONSE_BYTES = 3 * 1024 * 1024
MAX_PREFLIGHT_CLOSURE_BYTES = 2 * 1024 * 1024 * 1024
MAX_PREFLIGHT_CLOSURE_ENTRIES = 32_768
MAX_RUNNER_OUTPUT_BYTES = 2 * 1024 * 1024
MIN_EVIDENCE_RETENTION_MS = 30 * 24 * 60 * 60 * 1000
TERMINAL_STATES = frozenset(
    {"RESEARCH_CANDIDATE", "VALID_NOT_FASTER", "REJECTED", "INFRASTRUCTURE_FAILED"}
)
ACTIVE_STATES = frozenset({"BUILDING", "CHECKING", "MEASURING", "REPRODUCING"})
RESULT_STATES = frozenset({"RESEARCH_CANDIDATE", "VALID_NOT_FASTER"})
TRANSITIONS = {
    "BUILDING": frozenset({"CHECKING", "REJECTED", "INFRASTRUCTURE_FAILED"}),
    "CHECKING": frozenset({"MEASURING", "REJECTED", "INFRASTRUCTURE_FAILED"}),
    "MEASURING": frozenset({
        "REPRODUCING", "RESEARCH_CANDIDATE", "VALID_NOT_FASTER", "REJECTED",
        "INFRASTRUCTURE_FAILED"
    }),
    "REPRODUCING": frozenset({
        "RESEARCH_CANDIDATE", "VALID_NOT_FASTER", "REJECTED", "INFRASTRUCTURE_FAILED"
    }),
}
SAFE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class DispatcherError(RuntimeError):
    pass


class DeploymentChangedError(DispatcherError):
    pass


class EvidenceRetentionError(DispatcherError):
    pass


def _readiness_command_manifest(campaign: dict[str, Any], lab_root: Path) -> dict[str, Any]:
    """Build transport metadata without changing the signed campaign encoding."""
    protocol = campaign.get("oracle_protocol")
    if protocol is not None:
        protocol = dict(protocol)
        seconds = protocol.get("wall_seconds")
        # JSON.stringify encodes integral floats as integers. Normalize only
        # this derived field; campaign bytes and fractional limits stay intact.
        if isinstance(seconds, float) and seconds.is_integer():
            protocol["wall_seconds"] = int(seconds)
    return {
        "commands": campaign["commands"], "measurement": campaign["measurement"],
        "oracle_protocol": protocol,
        "oracle_runner_source_digest": source_file_set_identity(
            lab_root, ORACLE_RUNNER_IDENTITY_FILES
        )["digest"],
    }


class RunnerAttemptError(DispatcherError):
    def __init__(
        self,
        message: str,
        *,
        runner_input: bytes,
        stdout: bytes,
        stderr: bytes,
        private_artifacts: list[tuple[str, bytes]],
    ) -> None:
        super().__init__(message)
        self.runner_input = runner_input
        self.stdout = stdout
        self.stderr = stderr
        self.private_artifacts = private_artifacts


def _preflight_tree_digest(root: Path, *, allow_internal_links: bool = False) -> str:
    """Fingerprint trusted immutable input metadata, including ctime.

    Startup independently verifies their contents. Heartbeats enumerate trusted
    inode metadata instead of rehashing gigabytes during candidate measurement.
    """
    entries: list[dict[str, Any]] = []
    total = 0

    def metadata(value: os.stat_result) -> tuple[int, ...]:
        return (value.st_dev, value.st_ino, value.st_mode, value.st_uid,
                value.st_gid, value.st_nlink, value.st_size,
                value.st_mtime_ns, value.st_ctime_ns)

    def visit(name: str, relative: str, parent: int | None = None) -> None:
        nonlocal total
        if len(entries) >= MAX_PREFLIGHT_CLOSURE_ENTRIES:
            raise DispatcherError("preflight dependency closure is oversized")
        before = os.stat(name, dir_fd=parent, follow_symlinks=False)
        is_link = stat.S_ISLNK(before.st_mode)
        if is_link and relative == ".":
            raise DispatcherError("preflight dependency root must not be a symlink")
        if before.st_uid not in {0, os.getuid()} or (not is_link and before.st_mode & 0o022):
            raise DispatcherError("preflight dependency permissions changed")
        record: dict[str, Any] = {"path": relative, "metadata": metadata(before)}
        entries.append(record)
        if is_link and allow_internal_links:
            target = (root / relative).resolve(strict=True)
            if not target.is_relative_to(root.resolve(strict=True)):
                raise DispatcherError("preflight dependency link escapes its closure")
            record["link"] = os.readlink(name, dir_fd=parent)
            if metadata(os.stat(name, dir_fd=parent, follow_symlinks=False)) != metadata(before):
                raise DispatcherError("preflight dependency changed during capture")
            return
        if not (stat.S_ISDIR(before.st_mode) or stat.S_ISREG(before.st_mode)):
            raise DispatcherError("preflight dependency is not a regular file or directory")
        flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
        if stat.S_ISDIR(before.st_mode):
            flags |= os.O_DIRECTORY
        descriptor = os.open(name, flags, dir_fd=parent)
        try:
            if metadata(os.fstat(descriptor)) != metadata(before):
                raise DispatcherError("preflight dependency changed during capture")
            if stat.S_ISDIR(before.st_mode):
                for child in sorted(os.listdir(descriptor)):
                    visit(child, f"{relative}/{child}", descriptor)
            else:
                total += before.st_size
                if total > MAX_PREFLIGHT_CLOSURE_BYTES:
                    raise DispatcherError("preflight dependency closure is oversized")
            if metadata(os.fstat(descriptor)) != metadata(before):
                raise DispatcherError("preflight dependency changed during capture")
        finally:
            os.close(descriptor)
        if metadata(os.stat(name, dir_fd=parent, follow_symlinks=False)) != metadata(before):
            raise DispatcherError("preflight dependency changed during capture")

    try:
        visit(str(root), ".")
    except DispatcherError:
        raise
    except (OSError, RuntimeError) as exc:
        raise DispatcherError("preflight dependency closure is unreadable") from exc
    return _sha256(canonical_json_bytes(entries))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        raise DispatcherError("evaluator API redirects are forbidden")


def _exact_object(value: Any, keys: set[str], context: str) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != keys:
        raise DispatcherError(f"{context} has an invalid shape")
    return value


def _sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _content_digest(domain: str, value: Any) -> str:
    canonical = canonical_json_bytes(value).rstrip(b"\n")
    return _sha256(domain.encode("ascii") + b"\0" + canonical)


def _parse_patch_paths(patch: bytes) -> list[str]:
    try:
        parsed = subprocess.run(
            ["/usr/bin/git", "apply", "--numstat", "-z", "-"],
            input=patch, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            cwd="/", env={"GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1",
                           "GIT_DIR": "/dev/null", "LANG": "C", "LC_ALL": "C"},
            timeout=15, check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise DispatcherError("assigned patch could not be parsed") from exc
    if parsed.returncode != 0 or len(parsed.stdout) > 256_000:
        raise DispatcherError("assigned patch could not be parsed")
    paths: list[str] = []
    for field in parsed.stdout.split(b"\0"):
        if not field:
            continue
        try:
            _added, _deleted, raw_path = field.split(b"\t", 2)
            path = raw_path.decode("utf-8")
        except (ValueError, UnicodeError) as exc:
            raise DispatcherError("assigned patch paths are invalid") from exc
        if not path or path.startswith("/") or ".." in Path(path).parts or path in paths:
            raise DispatcherError("assigned patch paths are invalid")
        paths.append(path)
    if not paths:
        raise DispatcherError("assigned patch contains no changed path")
    return sorted(paths)


def _failure_diagnostic(exc: BaseException, phase: str) -> dict[str, Any]:
    message = re.sub(r"[^A-Za-z0-9 _:-]", "?", str(exc))[:160]
    causes = []
    cause = exc.__cause__
    while cause is not None and len(causes) < 4:
        causes.append(type(cause).__name__[:64])
        cause = cause.__cause__
    return {
        "schema_version": 1, "event": "EVALUATOR_DISPATCHER_FAILURE",
        "phase": phase, "error_type": type(exc).__name__[:64],
        "message": message, "cause_types": causes,
    }


def _emit_failure(exc: BaseException, phase: str) -> dict[str, Any]:
    diagnostic = _failure_diagnostic(exc, phase)
    print(json.dumps(diagnostic, sort_keys=True, separators=(",", ":")),
          file=os.sys.stderr, flush=True)
    return diagnostic


def _write_atomic(path: Path, value: bytes, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        os.fchmod(descriptor, mode)
        with os.fdopen(descriptor, "wb", closefd=True) as handle:
            handle.write(value)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    except BaseException:
        with contextlib.suppress(OSError):
            os.close(descriptor)
        with contextlib.suppress(OSError):
            os.unlink(temporary)
        raise


def _read_owned_private_file(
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
                or not minimum <= metadata.st_size <= maximum
            ):
                raise DispatcherError("reviewed runner artifact identity changed")
            chunks = []
            remaining = metadata.st_size
            while remaining:
                chunk = os.read(descriptor, min(remaining, 1024 * 1024))
                if not chunk:
                    raise DispatcherError("reviewed runner artifact identity changed")
                chunks.append(chunk)
                remaining -= len(chunk)
            if os.read(descriptor, 1):
                raise DispatcherError("reviewed runner artifact identity changed")
            after = os.fstat(descriptor)
            if (
                metadata.st_dev, metadata.st_ino, metadata.st_mode, metadata.st_uid,
                metadata.st_nlink, metadata.st_size, metadata.st_mtime_ns,
            ) != (
                after.st_dev, after.st_ino, after.st_mode, after.st_uid,
                after.st_nlink, after.st_size, after.st_mtime_ns,
            ):
                raise DispatcherError("reviewed runner artifact identity changed")
            return b"".join(chunks), metadata
        finally:
            os.close(descriptor)
    except DispatcherError:
        raise
    except OSError as exc:
        raise DispatcherError("reviewed runner artifact is unavailable") from exc


def _load_json(path: Path, *, maximum: int, context: str) -> dict[str, Any]:
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
        with os.fdopen(descriptor, "rb") as handle:
            metadata = os.fstat(descriptor)
            if (
                not stat.S_ISREG(metadata.st_mode)
                or metadata.st_uid not in {0, os.getuid()}
                or stat.S_IMODE(metadata.st_mode) & 0o022
                or metadata.st_size > maximum
            ):
                raise DispatcherError(f"{context} ownership or permissions are invalid")
            raw = handle.read(maximum + 1)
        if len(raw) > maximum:
            raise DispatcherError(f"{context} is too large")
        value = json.loads(raw.decode("utf-8"))
    except DispatcherError:
        raise
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise DispatcherError(f"{context} is invalid") from exc
    if not isinstance(value, dict):
        raise DispatcherError(f"{context} must be an object")
    return value


def _read_credential(path: Path) -> str:
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
        with os.fdopen(descriptor, "rb") as handle:
            metadata = os.fstat(descriptor)
            if (
                not stat.S_ISREG(metadata.st_mode)
                or metadata.st_nlink != 1
                or metadata.st_size < 32
                or metadata.st_size > 512
            ):
                raise DispatcherError("evaluator credential metadata is invalid")
            if stat.S_IMODE(metadata.st_mode) & 0o077:
                raise DispatcherError("evaluator credential permissions are too broad")
            raw = handle.read(513)
        token = raw.decode("ascii").strip()
    except DispatcherError:
        raise
    except (OSError, UnicodeError) as exc:
        raise DispatcherError("evaluator credential cannot be read") from exc
    if len(token) < 32 or any(ord(character) < 33 or ord(character) > 126 for character in token):
        raise DispatcherError("evaluator credential is malformed")
    return token


def _ensure_private_directory(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    metadata = path.lstat()
    if (
        not stat.S_ISDIR(metadata.st_mode)
        or metadata.st_uid not in {0, os.getuid()}
        or stat.S_IMODE(metadata.st_mode) & 0o022
    ):
        raise DispatcherError("dispatcher directory ownership or permissions are invalid")


class EvaluatorAPI:
    def __init__(self, origin: str, credential_path: Path, *, timeout_seconds: int = 20):
        parsed = urllib.parse.urlsplit(origin)
        if parsed.scheme != "https" or not parsed.netloc or parsed.path or parsed.query or parsed.fragment:
            raise DispatcherError("evaluator API origin must be an HTTPS origin")
        self.origin = origin.rstrip("/")
        self._credential_path = credential_path
        self._timeout = timeout_seconds
        self._opener = urllib.request.build_opener(_NoRedirect())

    @property
    def timeout_seconds(self) -> int:
        return self._timeout

    def request(self, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        if not path.startswith("/api/evaluator/") or "?" in path:
            raise DispatcherError("evaluator API path is invalid")
        payload = None if body is None else canonical_json_bytes(body)
        headers = {
            "Accept": "application/json",
            "User-Agent": "provably-fast-evaluator/1",
            "X-Evaluator-Token": _read_credential(self._credential_path),
        }
        if payload is not None:
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(
            self.origin + path, data=payload, headers=headers, method=method
        )
        try:
            with self._opener.open(request, timeout=self._timeout) as response:
                if urllib.parse.urlsplit(response.url).netloc != urllib.parse.urlsplit(self.origin).netloc:
                    raise DispatcherError("evaluator API origin changed")
                content_type = response.headers.get_content_type()
                declared = response.headers.get("Content-Length")
                if content_type != "application/json" or (
                    declared is not None and int(declared) > MAX_API_RESPONSE_BYTES
                ):
                    raise DispatcherError("evaluator API response metadata is invalid")
                raw = response.read(MAX_API_RESPONSE_BYTES + 1)
        except urllib.error.HTTPError as exc:
            raw = exc.read(MAX_API_RESPONSE_BYTES + 1)
            try:
                code = json.loads(raw).get("error", {}).get("code")
            except (UnicodeError, json.JSONDecodeError, AttributeError):
                code = None
            # Only bounded protocol codes or HTTP statuses enter diagnostics, never refusal bodies.
            if not isinstance(code, str) or not re.fullmatch(r"[A-Z][A-Z0-9_]{0,79}", code):
                code = f"HTTP_{exc.code}"
            raise DispatcherError(f"evaluator API refused request: {code}") from None
        except (OSError, ValueError, urllib.error.URLError) as exc:
            raise DispatcherError("evaluator API is unavailable") from exc
        if len(raw) > MAX_API_RESPONSE_BYTES:
            raise DispatcherError("evaluator API response is too large")
        try:
            value = json.loads(raw)
        except (UnicodeError, json.JSONDecodeError) as exc:
            raise DispatcherError("evaluator API response is invalid") from exc
        if not isinstance(value, dict):
            raise DispatcherError("evaluator API response must be an object")
        return value


class EvaluatorDispatcher:
    def __init__(
        self,
        config_path: Path,
        credential_path: Path,
        *,
        api_factory: Callable[[str, Path], EvaluatorAPI] = EvaluatorAPI,
        clock: Callable[[], float] = time.time,
    ):
        self.config_path = config_path if config_path.is_absolute() else Path.cwd() / config_path
        self.config = self._validate_config(_load_json(
            self.config_path, maximum=64 * 1024, context="dispatcher config"
        ))
        self.clock = clock
        self.api = api_factory(self.config["api_origin"], credential_path)
        self.state_root = Path(self.config["state_root"])
        self.evidence_root = Path(self.config["evidence_root"])
        self.lock_path = self.state_root / "dispatcher.lock"
        self.journal_path = self.state_root / "active-job.json"
        self._readiness: dict[str, Any] | None = None
        self._readiness_material_digest: str | None = None
        self._validated_material: dict[str, Any] | None = None
        self._validated_guard: str | None = None
        self._preflight_invalidated = False

    @staticmethod
    def _validate_config(value: dict[str, Any]) -> dict[str, Any]:
        keys = {
            "schema_version", "api_origin", "campaign_path", "source_path",
            "activation_public_key_path", "state_root", "evidence_root", "runner",
            "lease_seconds", "readiness_ttl_seconds", "runner_timeout_seconds",
            "poll_min_seconds", "poll_max_seconds",
        }
        _exact_object(value, keys, "dispatcher config")
        if value["schema_version"] != 1:
            raise DispatcherError("unsupported dispatcher config")
        for name in ("campaign_path", "source_path", "activation_public_key_path",
                     "state_root", "evidence_root"):
            if not isinstance(value[name], str) or not Path(value[name]).is_absolute():
                raise DispatcherError(f"{name} must be absolute")
        runner = _exact_object(value["runner"], {"path", "sha256"}, "runner")
        if (
            not isinstance(runner["path"], str)
            or not Path(runner["path"]).is_absolute()
            or not isinstance(runner["sha256"], str)
            or not SHA256_RE.fullmatch(runner["sha256"])
        ):
            raise DispatcherError("runner identity is invalid")
        if not isinstance(value["api_origin"], str):
            raise DispatcherError("api_origin is invalid")
        if type(value["lease_seconds"]) is not int or not 30 <= value["lease_seconds"] <= 300:
            raise DispatcherError("lease_seconds is invalid")
        if type(value["readiness_ttl_seconds"]) is not int or not 30 <= value["readiness_ttl_seconds"] <= 600:
            raise DispatcherError("readiness_ttl_seconds is invalid")
        if type(value["runner_timeout_seconds"]) is not int or not 60 <= value["runner_timeout_seconds"] <= 2700:
            raise DispatcherError("runner_timeout_seconds is invalid")
        if (
            not all(
                type(value[name]) in (int, float) and value[name] > 0
                for name in ("poll_min_seconds", "poll_max_seconds")
            )
            or value["poll_min_seconds"] > value["poll_max_seconds"]
        ):
            raise DispatcherError("poll interval is invalid")
        return value

    def _verified_runner_bytes(self) -> bytes:
        runner_path = Path(self.config["runner"]["path"])
        try:
            descriptor = os.open(runner_path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
            try:
                metadata = os.fstat(descriptor)
                if (
                    not stat.S_ISREG(metadata.st_mode)
                    or metadata.st_uid not in {0, os.getuid()}
                    or stat.S_IMODE(metadata.st_mode) & 0o022
                    or metadata.st_size > 64 * 1024 * 1024
                ):
                    raise DispatcherError("reviewed runner identity changed")
                chunks = []
                remaining = metadata.st_size
                while remaining:
                    chunk = os.read(descriptor, min(remaining, 1024 * 1024))
                    if not chunk:
                        raise DispatcherError("reviewed runner identity changed")
                    chunks.append(chunk)
                    remaining -= len(chunk)
            finally:
                os.close(descriptor)
        except DispatcherError:
            raise
        except OSError as exc:
            raise DispatcherError("reviewed runner identity changed") from exc
        value = b"".join(chunks)
        if _sha256(value) != self.config["runner"]["sha256"]:
            raise DispatcherError("reviewed runner identity changed")
        return value

    def _verify_runner(self) -> None:
        self._verified_runner_bytes()

    def _ensure_readiness(self, material: dict[str, Any]) -> dict[str, Any]:
        material_digest = _sha256(canonical_json_bytes(material))
        window_seconds = min(
            self.config["lease_seconds"], self.config["readiness_ttl_seconds"]
        )
        renewal_lead_seconds = window_seconds / 3 + min(30, window_seconds / 6)
        if (
            self._readiness is not None
            and self._readiness_material_digest == material_digest
            and isinstance(self._readiness.get("expires_at"), int)
            and self._readiness["expires_at"] > int((self.clock() + renewal_lead_seconds) * 1000)
        ):
            return self._readiness
        readiness = self.api.request("POST", "/api/evaluator/readiness", material)
        if (
            not isinstance(readiness.get("readiness_digest"), str)
            or not SHA256_RE.fullmatch(readiness["readiness_digest"])
            or not isinstance(readiness.get("deployment_digest"), str)
            or not SHA256_RE.fullmatch(readiness["deployment_digest"])
            or not isinstance(readiness.get("expires_at"), int)
        ):
            raise DispatcherError("readiness response is invalid")
        self._readiness = readiness
        self._readiness_material_digest = material_digest
        return readiness

    def _preflight_guard(self) -> str:
        """Reuse only unchanged evaluator-owned activation/deployment inputs.

        Configuration, source/Git identity, public key, toolchains, environment,
        containment and trusted immutable filesystem closures must still match
        the inputs independently verified by this process at startup.
        """
        campaign_path = Path(self.config["campaign_path"])
        campaign, _ = validate_frozen_linux_x86_campaign(campaign_path)
        source = Path(self.config["source_path"])
        verify_source(source, campaign["upstream"]["commit"], campaign["upstream"]["repository"])
        if _load_json(self.config_path, maximum=64 * 1024, context="dispatcher config") != self.config:
            raise DispatcherError("dispatcher configuration changed; restart required")
        self._verify_runner()
        lab_root = Path(__file__).resolve().parents[1]
        runner_files = (*CALIBRATION_RUNNER_FILES,
                        "pvfast_lab/evaluator_artifacts.py",
                        "pvfast_lab/candidate_command.py",
                        "pvfast_lab/evaluator_dispatcher.py",
                        "pvfast_lab/evaluator_candidate_runner.py",
                        "scripts/evaluator_dispatcher.py",
                        "scripts/evaluator_candidate_runner.py")
        environment = clean_environment({})
        _, rustc = selected_rustc_identity(campaign["upstream"]["toolchain"], environment)
        _, cargo = selected_cargo_identity(campaign["upstream"]["toolchain"], environment)
        cargo_home = Path(os.environ.get("CARGO_HOME", str(Path.home() / ".cargo")))
        cache_identity = {
            name: _preflight_tree_digest(cargo_home / name, allow_internal_links=True)
            for name in ("registry", "git") if (cargo_home / name).exists()
        }
        git_common = subprocess.run(
            ["/usr/bin/git", "rev-parse", "--path-format=absolute", "--git-common-dir"],
            cwd=source, check=True, capture_output=True, text=True, timeout=10,
            env=environment,
        ).stdout.strip()
        if os.path.lexists(Path(git_common) / "objects/info/alternates"):
            raise DispatcherError("upstream object database has an external dependency")
        git_settings = subprocess.run(
            ["/usr/bin/git", "config", "--local", "--no-includes", "--name-only", "--list"],
            cwd=source, check=True, capture_output=True, text=True, timeout=10,
            env=environment,
        ).stdout.splitlines()
        if os.path.lexists(Path(git_common) / "config.worktree"):
            git_settings.extend(subprocess.run(
                ["/usr/bin/git", "config", "--file", str(Path(git_common) / "config.worktree"),
                 "--no-includes", "--name-only", "--list"],
                cwd=source, check=True, capture_output=True, text=True, timeout=10,
                env=environment,
            ).stdout.splitlines())
        if any(name.lower().startswith(("include.", "includeif.")) for name in git_settings):
            raise DispatcherError("upstream Git configuration has an external dependency")
        git_metadata = {
            name: _preflight_tree_digest(Path(git_common) / name)
            for name in ("config", "config.worktree", "info", "refs", "packed-refs", "shallow")
            if os.path.lexists(Path(git_common) / name)
        }
        repository = lab_root.parents[1]
        identity = subprocess.run(
            ["/usr/bin/git", "rev-parse", "HEAD^{commit}", "HEAD^{tree}"],
            cwd=repository, check=True, capture_output=True, text=True, timeout=10,
            env=environment,
        ).stdout.splitlines()
        dirty = subprocess.run(
            ["/usr/bin/git", "-c", "core.fsmonitor=false", "status", "--porcelain", "--untracked-files=no"],
            cwd=repository, check=True, capture_output=True, text=True, timeout=10,
            env=environment,
        ).stdout
        if len(identity) != 2 or dirty:
            raise DispatcherError("runner Git identity changed")
        from .oracle_containment import build_requested_containment

        mode, factory = build_requested_containment(30)
        if mode != "cgroup-supervised":
            raise DispatcherError("dispatcher oracle containment changed")
        factory()
        return _sha256(canonical_json_bytes({
            "config": self.config,
            "calibration": _preflight_tree_digest(campaign_path.parent),
            "public_key": _preflight_tree_digest(Path(self.config["activation_public_key_path"])),
            "source_objects": _preflight_tree_digest(Path(git_common) / "objects"),
            "source_git_metadata": git_metadata,
            "source_identity": source_file_set_identity(lab_root, tuple(dict.fromkeys(runner_files))),
            "git_identity": identity, "rustc": rustc, "cargo": cargo,
            "rustup_home": _preflight_tree_digest(Path(os.environ["RUSTUP_HOME"])),
            "environment": environment,
            "oracle_environment": {name: value for name, value in os.environ.items()
                                   if name.startswith("PVFAST_ORACLE_")},
            "cargo_home": str(cargo_home), "cargo_cache": cache_identity,
        }))

    def _ready_material(self) -> dict[str, Any]:
        if self._preflight_invalidated:
            raise DeploymentChangedError("validated deployment inputs changed; restart required")
        was_validated = self._validated_material is not None
        try:
            guard = self._preflight_guard()
            if self._validated_material is None:
                material = self.preflight()
                if self._preflight_guard() != guard:
                    self._preflight_invalidated = True
                    raise DeploymentChangedError("preflight inputs changed during verification")
                self._validated_material = material
                self._validated_guard = guard
            elif guard != self._validated_guard:
                self._preflight_invalidated = True
                raise DeploymentChangedError("validated deployment inputs changed; restart required")
            return self._validated_material
        except BaseException as exc:
            self._validated_material = None
            self._validated_guard = None
            self._readiness = None
            self._readiness_material_digest = None
            if was_validated:
                self._preflight_invalidated = True
                raise DeploymentChangedError("validated deployment inputs became unusable; restart required") from exc
            raise

    def preflight(self) -> dict[str, Any]:
        campaign_path = Path(self.config["campaign_path"])
        source = Path(self.config["source_path"])
        self._verify_runner()
        campaign, receipt = validate_frozen_linux_x86_campaign(campaign_path)
        try:
            require_campaign_evidence_capacity(campaign)
        except ValueError as exc:
            raise DispatcherError(str(exc)) from exc
        verify_source(source, campaign["upstream"]["commit"], campaign["upstream"]["repository"])
        old_key = os.environ.get("PVFAST_CAMPAIGN_ACTIVATION_PUBLIC_KEY_FILE")
        os.environ["PVFAST_CAMPAIGN_ACTIVATION_PUBLIC_KEY_FILE"] = self.config[
            "activation_public_key_path"
        ]
        try:
            decision, _ = require_linux_x86_activation(campaign_path, campaign, source=source)
        finally:
            if old_key is None:
                os.environ.pop("PVFAST_CAMPAIGN_ACTIVATION_PUBLIC_KEY_FILE", None)
            else:
                os.environ["PVFAST_CAMPAIGN_ACTIVATION_PUBLIC_KEY_FILE"] = old_key
        lab_root = Path(__file__).resolve().parents[1]
        runner_files = (*ORACLE_RUNNER_IDENTITY_FILES,
                        "pvfast_lab/evaluator_artifacts.py",
                        "pvfast_lab/candidate_command.py",
                        "pvfast_lab/evaluator_dispatcher.py",
                        "pvfast_lab/evaluator_candidate_runner.py",
                        "scripts/evaluator_dispatcher.py",
                        "scripts/evaluator_candidate_runner.py")
        source_identity = source_file_set_identity(lab_root, runner_files)
        repository_root = lab_root.parents[1]
        runner_commit = subprocess.run(
            ["git", "rev-parse", "HEAD^{commit}"], cwd=repository_root,
            check=True, capture_output=True, text=True, timeout=10,
        ).stdout.strip()
        runner_tree = subprocess.run(
            ["git", "rev-parse", "HEAD^{tree}"], cwd=repository_root,
            check=True, capture_output=True, text=True, timeout=10,
        ).stdout.strip()
        dirty = subprocess.run(
            ["git", "status", "--porcelain", "--untracked-files=no"], cwd=repository_root,
            check=True, capture_output=True, text=True, timeout=10,
        ).stdout
        if (
            not re.fullmatch(r"[0-9a-f]{40}", runner_commit)
            or not re.fullmatch(r"[0-9a-f]{40}", runner_tree)
            or dirty
        ):
            raise DispatcherError("runner Git identity is invalid")
        commands = _readiness_command_manifest(campaign, lab_root)
        host_facts = receipt["host_policy"]
        self._campaign = campaign
        return {
            "campaign_id": campaign["campaign_id"],
            "campaign_digest": sha256_bytes(canonical_json_bytes(campaign)),
            "policy_version": "reviewed-fast-path-v1",
            "upstream_repository": campaign["upstream"]["repository"],
            "upstream_commit": campaign["upstream"]["commit"],
            "upstream_tree": campaign["upstream"]["tree"],
            "toolchain": campaign["upstream"]["toolchain"],
            "edit_policy_digest": edit_policy_digest(campaign),
            "command_manifest": commands,
            "command_manifest_digest": sha256_bytes(canonical_json_bytes(commands)),
            "runner_commit": runner_commit, "runner_tree": runner_tree,
            "runner_source_digest": source_identity["digest"],
            "runner_binary_digest": self.config["runner"]["sha256"],
            "host_facts": host_facts,
            "host_facts_digest": sha256_bytes(canonical_json_bytes(host_facts)),
            "activation_decision_digest": decision["decision_digest"],
            "ttl_seconds": self.config["readiness_ttl_seconds"],
        }

    def _journal(self, value: dict[str, Any]) -> None:
        _write_atomic(self.journal_path, canonical_json_bytes(value))

    def _load_journal(self) -> dict[str, Any] | None:
        if not self.journal_path.exists():
            return None
        value = _load_json(self.journal_path, maximum=MAX_RESPONSE_BYTES,
                           context="dispatcher recovery journal")
        if value.get("schema_version") != 1 or value.get("phase") not in {
            "CLAIMED", "RUNNER_COMPLETE", "TRANSITIONING", "TERMINAL", "RELEASED"
        }:
            raise DispatcherError("dispatcher recovery journal is invalid")
        return value

    def _retain_runner_record(
        self, job: dict[str, Any], runner_input: bytes, stdout: bytes, stderr: bytes,
        result: dict[str, Any], public_artifact: tuple[str, bytes] | None = None,
        private_artifacts: list[tuple[str, bytes]] | None = None,
    ) -> dict[str, Any]:
        completed_at = int(self.clock() * 1000)
        retain_until = completed_at + MIN_EVIDENCE_RETENTION_MS + 24 * 60 * 60 * 1000
        manifest = {
            "schema_version": 1, "truth_label": "EVALUATOR_PRIVATE_ATTEMPT_RECORD",
            "job_id": job["job_id"], "attempt_number": job["attempt_number"],
            "fence": job["fence"], "completed_at": completed_at,
            "retain_until": retain_until,
            "runner_input": {"name": "runner-input.json", "sha256": _sha256(runner_input),
                             "byte_length": len(runner_input)},
            "stdout": {"name": "stdout.bin", "sha256": _sha256(stdout),
                       "byte_length": len(stdout)},
            "stderr": {"name": "stderr.bin", "sha256": _sha256(stderr),
                       "byte_length": len(stderr)},
            "public_artifact": (
                {
                    "name": public_artifact[0],
                    "sha256": _sha256(public_artifact[1]),
                    "byte_length": len(public_artifact[1]),
                }
                if public_artifact is not None else None
            ),
            "private_artifacts": [
                {"name": name, "sha256": _sha256(value), "byte_length": len(value)}
                for name, value in (private_artifacts or [])
            ],
            "result": result,
        }
        manifest_bytes = canonical_json_bytes(manifest)
        digest = _sha256(manifest_bytes)
        directory = self.evidence_root / "sha256" / digest[:2] / digest
        directory.parent.mkdir(parents=True, exist_ok=True, mode=0o700)

        def verify_retained(root: Path) -> None:
            expected = {
                "runner-input.json": runner_input,
                "stdout.bin": stdout,
                "stderr.bin": stderr,
                "manifest.json": manifest_bytes,
            }
            if public_artifact is not None:
                expected[public_artifact[0]] = public_artifact[1]
            expected.update({f"raw/{name}": value for name, value in private_artifacts or []})
            for name, value in expected.items():
                path = root / name
                retained, metadata = _read_owned_private_file(
                    path,
                    maximum=max(1, len(value)),
                    minimum=0,
                )
                if metadata.st_size != len(value) or not hmac.compare_digest(retained, value):
                    raise DispatcherError("private evidence identity collision")

        staging = Path(tempfile.mkdtemp(prefix=f".{digest}.", dir=directory.parent))
        try:
            _write_atomic(staging / "runner-input.json", runner_input, mode=0o400)
            _write_atomic(staging / "stdout.bin", stdout, mode=0o400)
            _write_atomic(staging / "stderr.bin", stderr, mode=0o400)
            if public_artifact is not None:
                _write_atomic(staging / public_artifact[0], public_artifact[1], mode=0o400)
            for name, value in private_artifacts or []:
                _write_atomic(staging / "raw" / name, value, mode=0o400)
            _write_atomic(staging / "manifest.json", manifest_bytes, mode=0o400)
            verify_retained(staging)
            for retained_directory in sorted(
                (path for path in staging.rglob("*") if path.is_dir()), reverse=True
            ):
                retained_directory.chmod(0o500)
            staging.chmod(0o500)
            os.rename(staging, directory)
            parent_descriptor = os.open(directory.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(parent_descriptor)
            finally:
                os.close(parent_descriptor)
        except FileExistsError:
            verify_retained(directory)
        finally:
            if staging.exists():
                shutil.rmtree(staging)
        return {
            "name": "attempt-manifest.json", "media_type": "application/json",
            "byte_length": len(manifest_bytes), "digest": digest,
            "storage_reference": f"sha256/{digest[:2]}/{digest}/manifest.json",
            "retain_until": retain_until,
        }

    def _validated_assignment(
        self, assigned: dict[str, Any], job: dict[str, Any]
    ) -> tuple[dict[str, Any], bytes]:
        assigned = _exact_object(assigned, {"schema_version", "job", "submission"},
                                 "assigned response")
        if assigned["schema_version"] != 1 or not isinstance(assigned["job"], dict):
            raise DispatcherError("assigned response is invalid")
        assigned_job = assigned["job"]
        for key in ("job_id", "submission_id", "campaign_id", "campaign_digest",
                    "policy_version", "state", "state_version", "attempt_number",
                    "fence", "lease_expires_at"):
            if assigned_job.get(key) != job.get(key):
                raise DispatcherError("assigned job identity mismatch")
        submission = _exact_object(assigned["submission"], {
            "patch_digest", "patch_size", "patch_base64", "changed_paths", "parents",
            "proposal_id", "agent", "model",
        }, "assigned submission")
        if (
            not isinstance(submission["patch_digest"], str)
            or not SHA256_RE.fullmatch(submission["patch_digest"])
            or type(submission["patch_size"]) is not int
            or not 1 <= submission["patch_size"] <= 1_048_576
            or not isinstance(submission["changed_paths"], list)
            or not 1 <= len(submission["changed_paths"]) <= 256
            or not all(isinstance(path, str) and 1 <= len(path) <= 512
                       for path in submission["changed_paths"])
            or not isinstance(submission["parents"], list)
            or len(submission["parents"]) > 8
            or not all(isinstance(parent, str) and SAFE_ID_RE.fullmatch(parent)
                       for parent in submission["parents"])
            or submission["proposal_id"] is not None
            and (not isinstance(submission["proposal_id"], str)
                 or not SAFE_ID_RE.fullmatch(submission["proposal_id"]))
            or any(value is not None and (not isinstance(value, str) or len(value) > 128)
                   for value in (submission["agent"], submission["model"]))
        ):
            raise DispatcherError("assigned submission metadata is invalid")
        try:
            patch = base64.b64decode(submission["patch_base64"], validate=True)
        except (ValueError, TypeError) as exc:
            raise DispatcherError("assigned patch encoding is invalid") from exc
        if _sha256(patch) != submission["patch_digest"] or len(patch) != submission["patch_size"]:
            raise DispatcherError("assigned patch identity mismatch")
        actual_paths = _parse_patch_paths(patch)
        if actual_paths != sorted(submission["changed_paths"]):
            raise DispatcherError("declared and parsed patch paths differ")
        campaign = getattr(self, "_campaign", None)
        if not isinstance(campaign, dict):
            raise DispatcherError("validated campaign is unavailable")
        accepted, rejected = classify_paths(actual_paths, campaign)
        if rejected or accepted != actual_paths:
            raise DispatcherError("assigned patch violates the frozen edit surface")
        return submission, patch

    @staticmethod
    def _stop_runner(process: subprocess.Popen[bytes]) -> None:
        if process.poll() is None:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=10)

    @staticmethod
    def _validate_events(events: Any) -> list[dict[str, Any]]:
        if not isinstance(events, list) or not 1 <= len(events) <= 4:
            raise DispatcherError("reviewed runner events are invalid")
        state = "BUILDING"
        validated: list[dict[str, Any]] = []
        for index, value in enumerate(events):
            event = _exact_object(value, {
                "new_state", "reason_code", "input_digest", "result"
            }, "runner event")
            new_state = event["new_state"]
            if not isinstance(new_state, str) or new_state not in TRANSITIONS.get(state, frozenset()):
                raise DispatcherError("reviewed runner transition sequence is invalid")
            if (
                not isinstance(event["reason_code"], str)
                or not re.fullmatch(r"[A-Z][A-Z0-9_]{2,63}", event["reason_code"])
                or not isinstance(event["input_digest"], str)
                or not SHA256_RE.fullmatch(event["input_digest"])
            ):
                raise DispatcherError("reviewed runner event metadata is invalid")
            has_result = event["result"] is not None
            if has_result != (new_state in RESULT_STATES):
                raise DispatcherError("reviewed runner result/state binding is invalid")
            if has_result:
                result = _exact_object(event["result"], {
                    "byte_length", "digest", "media_type", "name",
                    "signature_reference", "storage_class",
                }, "runner public result")
                if (
                    type(result["byte_length"]) is not int
                    or not 1 <= result["byte_length"] <= 1_048_576
                    or not isinstance(result["digest"], str)
                    or not SHA256_RE.fullmatch(result["digest"])
                    or not isinstance(result["name"], str)
                    or not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", result["name"])
                    or not isinstance(result["media_type"], str)
                    or not re.fullmatch(r"[a-z0-9.+-]+/[a-z0-9.+-]+", result["media_type"])
                    or len(result["media_type"]) > 128
                    or result["storage_class"] != "PUBLIC_SANITIZED"
                    or result["signature_reference"] is not None
                ):
                    raise DispatcherError("reviewed runner public result is invalid")
            if new_state in TERMINAL_STATES and index != len(events) - 1:
                raise DispatcherError("reviewed runner terminal event must be last")
            state = new_state
            validated.append(event)
        if state not in TERMINAL_STATES:
            raise DispatcherError("reviewed runner did not produce a terminal event")
        return validated

    def _run_fixed_runner_inner(
        self, assigned: dict[str, Any], job: dict[str, Any]
    ) -> dict[str, Any]:
        submission, patch = self._validated_assignment(assigned, job)
        attempt_root = self.state_root / "attempts" / f"{job['job_id']}-{job['fence']}"
        _ensure_private_directory(attempt_root)
        runner_path = attempt_root / "reviewed-runner"
        _write_atomic(runner_path, self._verified_runner_bytes(), mode=0o500)
        patch_path = attempt_root / "candidate.patch"
        _write_atomic(patch_path, patch)
        request = {
            "schema_version": 1, "job": job, "submission": {
                **submission, "patch_base64": None, "patch_path": str(patch_path),
            }, "evidence_root": str(attempt_root),
        }
        runner_input = canonical_json_bytes(request)
        _write_atomic(attempt_root / "runner-input.json", runner_input, mode=0o400)
        stdout_file = attempt_root / "runner.stdout"
        stderr_file = attempt_root / "runner.stderr"
        deadline = self.clock() + self.config["runner_timeout_seconds"]
        process = subprocess.Popen(
            [str(runner_path)], stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=attempt_root,
            env={"HOME": str(attempt_root), "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
                 "PATH": "/usr/local/bin:/usr/bin:/bin", "TZ": "UTC"},
            start_new_session=True,
        )
        if process.stdin is None or process.stdout is None or process.stderr is None:
            self._stop_runner(process)
            raise DispatcherError("reviewed runner streams are unavailable")
        selector = selectors.DefaultSelector()
        streams = {
            process.stdout: bytearray(),
            process.stderr: bytearray(),
        }
        for handle in (process.stdin, process.stdout, process.stderr):
            os.set_blocking(handle.fileno(), False)
        selector.register(process.stdin, selectors.EVENT_WRITE, "stdin")
        selector.register(process.stdout, selectors.EVENT_READ, "stdout")
        selector.register(process.stderr, selectors.EVENT_READ, "stderr")
        input_offset = 0
        output_failure: DispatcherError | None = None
        runner_failure: DispatcherError | None = None
        drain_deadline: float | None = None
        try:
            heartbeat_period = min(
                self.config["lease_seconds"], self.config["readiness_ttl_seconds"]
            ) / 3
            heartbeat_at = self.clock() + heartbeat_period
            while process.poll() is None or any(
                key.data in {"stdout", "stderr"}
                for key in selector.get_map().values()
            ):
                now = self.clock()
                if process.poll() is not None and drain_deadline is None:
                    drain_deadline = time.monotonic() + 2.0
                if (
                    drain_deadline is not None
                    and time.monotonic() >= drain_deadline
                ):
                    runner_failure = DispatcherError(
                        "reviewed runner streams did not close"
                    )
                    break
                if process.poll() is None and now >= deadline:
                    self._stop_runner(process)
                    output_failure = DispatcherError("reviewed runner exceeded its time bound")
                wait = 0.05 if process.poll() is not None else min(
                    0.25, max(0.0, deadline - now), max(0.0, heartbeat_at - now)
                )
                events = selector.select(wait)
                for key, _events in events:
                    handle = key.fileobj
                    if key.data == "stdin":
                        if output_failure is not None:
                            selector.unregister(process.stdin)
                            process.stdin.close()
                            continue
                        try:
                            written = os.write(
                                process.stdin.fileno(),
                                runner_input[input_offset:input_offset + 65536],
                            )
                        except BlockingIOError:
                            continue
                        except (BrokenPipeError, OSError) as exc:
                            self._stop_runner(process)
                            if runner_failure is None:
                                runner_failure = DispatcherError(
                                    "reviewed runner refused its input"
                                )
                            continue
                        input_offset += written
                        if input_offset == len(runner_input):
                            selector.unregister(process.stdin)
                            process.stdin.close()
                        continue
                    try:
                        chunk = os.read(handle.fileno(), 65536)
                    except BlockingIOError:
                        continue
                    if not chunk:
                        selector.unregister(handle)
                        handle.close()
                        continue
                    destination = streams[handle]
                    remaining = MAX_RUNNER_OUTPUT_BYTES - len(destination)
                    destination.extend(chunk[:max(0, remaining)])
                    if len(chunk) > remaining:
                        self._stop_runner(process)
                        output_failure = DispatcherError(
                            "reviewed runner output exceeded its bound"
                        )
                if process.poll() is None and self.clock() >= heartbeat_at:
                    try:
                        self._renew(job)
                    except DispatcherError as exc:
                        self._stop_runner(process)
                        if runner_failure is None:
                            runner_failure = exc
                    heartbeat_at = self.clock() + heartbeat_period
                if output_failure is not None and process.poll() is not None:
                    continue
            if (
                input_offset != len(runner_input)
                and output_failure is None
                and runner_failure is None
            ):
                runner_failure = DispatcherError("reviewed runner refused its input")
        finally:
            selector.close()
            for handle in (process.stdin, process.stdout, process.stderr):
                if handle is not None and not handle.closed:
                    handle.close()
        stdout = bytes(streams[process.stdout])
        stderr = bytes(streams[process.stderr])
        _write_atomic(stdout_file, stdout)
        _write_atomic(stderr_file, stderr)
        if output_failure is not None:
            raise output_failure
        if runner_failure is not None:
            raise runner_failure
        if process.returncode != 0:
            # Recognize only the fixed runner's bounded, non-secret size diagnostic.
            if re.fullmatch(
                rb"candidate runner failed: EVIDENCE_FILE_SIZE_INVALID: bytes=[0-9]{1,12}; "
                rb"minimum=[0-9]{1,12}; maximum=[0-9]{1,12}\n", stderr
            ):
                raise EvidenceRetentionError("reviewed runner evidence size exceeded")
            raise DispatcherError("reviewed runner failed")
        try:
            result = json.loads(stdout)
        except (UnicodeError, json.JSONDecodeError) as exc:
            raise DispatcherError("reviewed runner response is invalid") from exc
        result = _exact_object(
            result, {"schema_version", "events", "private_artifacts"}, "runner response"
        )
        if result["schema_version"] != 1:
            raise DispatcherError("reviewed runner events are invalid")
        result["events"] = self._validate_events(result["events"])
        attempt_root_resolved = attempt_root.resolve(strict=True)
        private_metadata = result["private_artifacts"]
        if (
            not isinstance(private_metadata, list)
            or not 2 <= len(private_metadata) <= MAX_PRIVATE_ARTIFACT_COUNT
        ):
            raise DispatcherError("reviewed runner private artifact manifest is invalid")
        private_artifacts: list[tuple[str, bytes]] = []
        private_names: set[str] = set()
        private_total = 0
        for value in private_metadata:
            metadata = _exact_object(
                value, {"name", "byte_length", "digest"}, "runner private artifact"
            )
            name = metadata["name"]
            relative = Path(name) if isinstance(name, str) else Path(".")
            if (
                not isinstance(name, str)
                or relative.is_absolute()
                or relative.as_posix() != name
                or not relative.parts
                or any(part in {"", ".", ".."} for part in relative.parts)
                or name in private_names
                or type(metadata["byte_length"]) is not int
                or metadata["byte_length"] < 0
                or not isinstance(metadata["digest"], str)
                or not SHA256_RE.fullmatch(metadata["digest"])
            ):
                raise DispatcherError("reviewed runner private artifact manifest is invalid")
            limit = min(private_artifact_limit(name),
                        MAX_PRIVATE_ARTIFACT_TOTAL_BYTES - private_total)
            if metadata["byte_length"] > limit:
                raise EvidenceRetentionError(
                    f"EVIDENCE_CAPACITY_EXCEEDED: bytes={metadata['byte_length']}; limit={limit}"
                )
            private_names.add(name)
            path = attempt_root / relative
            parent = path.parent.resolve(strict=True)
            if parent != attempt_root_resolved and attempt_root_resolved not in parent.parents:
                raise DispatcherError("reviewed runner private artifact path escaped")
            current = attempt_root
            for part in relative.parts[:-1]:
                current = current / part
                if current.is_symlink():
                    raise DispatcherError("reviewed runner private artifact path is invalid")
            artifact_bytes, artifact_stat = _read_owned_private_file(
                path, maximum=limit, minimum=0
            )
            if (
                artifact_stat.st_size != metadata["byte_length"]
                or _sha256(artifact_bytes) != metadata["digest"]
            ):
                raise DispatcherError("reviewed runner private artifact identity changed")
            private_total += len(artifact_bytes)
            if private_total > MAX_PRIVATE_ARTIFACT_TOTAL_BYTES:
                raise DispatcherError("reviewed runner private artifact bytes exceeded")
            private_artifacts.append((name, artifact_bytes))
        if "results.jsonl" not in private_names or not any(
            name.startswith("candidate-evidence/") and name.endswith("/result.json")
            for name in private_names
        ):
            raise DispatcherError("reviewed runner private evidence is incomplete")
        public_artifact: tuple[str, bytes] | None = None
        result_events = [event for event in result["events"] if event["result"] is not None]
        if result_events:
            metadata = result_events[0]["result"]
            public_path = attempt_root / metadata["name"]
            public_bytes, public_stat = _read_owned_private_file(
                public_path, maximum=1_048_576
            )
            if (
                public_stat.st_size != metadata["byte_length"]
                or len(public_bytes) != public_stat.st_size
                or _sha256(public_bytes) != metadata["digest"]
            ):
                raise DispatcherError("reviewed runner public result identity changed")
            public_artifact = (metadata["name"], public_bytes)
        self._renew(job)
        private_record = self._retain_runner_record(
            job, runner_input, stdout, stderr, result, public_artifact, private_artifacts
        )
        delivery = {}
        if public_artifact is not None:
            if len(public_artifact[1]) > 16_384:
                raise DispatcherError("sanitized result exceeds hosted delivery limit")
            # Attach only bytes reopened, identity-checked and retained by us,
            # never a content field supplied in the runner's stdout protocol.
            delivery["public_content_base64"] = base64.b64encode(public_artifact[1]).decode("ascii")
        return {"events": result["events"], "private_record": private_record, **delivery}

    def _run_fixed_runner(self, assigned: dict[str, Any], job: dict[str, Any]) -> dict[str, Any]:
        try:
            return self._run_fixed_runner_inner(assigned, job)
        except RunnerAttemptError:
            raise
        except DispatcherError as exc:
            attempt_root = self.state_root / "attempts" / f"{job['job_id']}-{job['fence']}"

            def retained(name: str, maximum: int) -> bytes:
                path = attempt_root / name
                try:
                    value, _metadata = _read_owned_private_file(
                        path, maximum=maximum, minimum=0
                    )
                    return value
                except DispatcherError:
                    return b""

            private_artifacts: list[tuple[str, bytes]] = []
            private_total = 0
            roots = [attempt_root / "results.jsonl", attempt_root / "candidate-evidence"]
            candidates: list[Path] = []
            if roots[0].is_file() and not roots[0].is_symlink():
                candidates.append(roots[0])
            if roots[1].is_dir() and not roots[1].is_symlink():
                candidates.extend(
                    sorted(path for path in roots[1].rglob("*") if path.is_file())
                )
            for path in candidates[:MAX_PRIVATE_ARTIFACT_COUNT]:
                try:
                    value, metadata = _read_owned_private_file(
                        path, maximum=min(private_artifact_limit(path.relative_to(attempt_root).as_posix()),
                                          MAX_PRIVATE_ARTIFACT_TOTAL_BYTES - private_total), minimum=0
                    )
                except DispatcherError:
                    continue
                private_total += metadata.st_size
                if private_total > MAX_PRIVATE_ARTIFACT_TOTAL_BYTES:
                    break
                private_artifacts.append(
                    (path.relative_to(attempt_root).as_posix(), value)
                )
            raise RunnerAttemptError(
                str(exc),
                runner_input=retained("runner-input.json", MAX_RESPONSE_BYTES),
                stdout=retained("runner.stdout", MAX_RUNNER_OUTPUT_BYTES),
                stderr=retained("runner.stderr", MAX_RUNNER_OUTPUT_BYTES),
                private_artifacts=private_artifacts,
            ) from exc

    def _status(self, job: dict[str, Any]) -> dict[str, Any]:
        status = self.api.request(
            "GET", f"/api/evaluator/jobs/{job['job_id']}/status"
        )
        if status.get("job_id") != job.get("job_id"):
            raise DispatcherError("recovery job identity changed")
        return status

    def _renew(self, job: dict[str, Any]) -> dict[str, Any]:
        readiness = self._ensure_readiness(self._ready_material())
        if readiness.get("deployment_digest") != job.get("deployment_digest"):
            raise DispatcherError("running job deployment identity changed")
        renewed = self.api.request("POST", "/api/evaluator/renew", {
            "job_id": job["job_id"], "fence": job["fence"],
            "lease_seconds": self.config["lease_seconds"],
        })
        if renewed.get("job_id") != job["job_id"] or renewed.get("fence") != job["fence"]:
            raise DispatcherError("evaluator lease identity changed")
        job["lease_expires_at"] = renewed.get("lease_expires_at")
        return renewed

    def _commit_outcome(
        self, job: dict[str, Any], outcome: dict[str, Any], start_index: int = 0,
        pending: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        events = self._validate_events(outcome.get("events"))
        private_record = _exact_object(outcome.get("private_record"), {
            "name", "media_type", "byte_length", "digest", "retain_until",
            "storage_reference",
        }, "private evaluator record")
        if (
            not isinstance(private_record["name"], str)
            or not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", private_record["name"])
            or not isinstance(private_record["media_type"], str)
            or not re.fullmatch(r"[a-z0-9.+-]+/[a-z0-9.+-]+", private_record["media_type"])
            or len(private_record["media_type"]) > 128
            or type(private_record["byte_length"]) is not int
            or not 1 <= private_record["byte_length"] <= 10_737_418_240
            or not isinstance(private_record["digest"], str)
            or not SHA256_RE.fullmatch(private_record["digest"])
            or not isinstance(private_record["storage_reference"], str)
            or not re.fullmatch(r"(?!/)(?!.*[.][.])[A-Za-z0-9._/-]{1,256}",
                                private_record["storage_reference"])
            or type(private_record["retain_until"]) is not int
            or private_record["retain_until"] < int(self.clock() * 1000) + MIN_EVIDENCE_RETENTION_MS
        ):
            raise DispatcherError("private evaluator record is invalid")
        current = self._status(job)
        if pending is not None:
            expected = pending["expected_state_version"]
            if current.get("state_version") == expected:
                self._renew(job)
                current = self.api.request("POST", "/api/evaluator/transition", pending)
            elif not (
                current.get("state_version") == expected + 1
                and current.get("state") == pending["new_state"]
                and current.get("transition_request_digest") == _content_digest(
                    "provably.fast/evaluator-transition-request/v1", pending
                )
            ):
                raise DispatcherError("pending transition no longer matches evaluator state")
            start_index += 1
        for index in range(start_index, len(events)):
            if current.get("terminal"):
                break
            self._renew(job)
            event = events[index]
            terminal = event["new_state"] in TERMINAL_STATES
            body = {
                "job_id": current["job_id"], "fence": current["fence"],
                "expected_state_version": current["state_version"],
                "new_state": event["new_state"], "reason_code": event["reason_code"],
                "input_digest": event["input_digest"],
            }
            if terminal:
                body["private_record"] = private_record
            if event["result"] is not None:
                body["result"] = {
                    **event["result"],
                    **({"content_base64": outcome["public_content_base64"]}
                       if "public_content_base64" in outcome else {}),
                }
            self._journal({
                "schema_version": 1, "phase": "TRANSITIONING", "job": job,
                "outcome": outcome, "next_event_index": index,
                "pending_transition": body,
            })
            current = self.api.request("POST", "/api/evaluator/transition", body)
            self._journal({
                "schema_version": 1, "phase": "RUNNER_COMPLETE", "job": job,
                "outcome": outcome, "next_event_index": index + 1,
            })
        if not current.get("terminal"):
            raise DispatcherError("reviewed runner did not produce a terminal event")
        self._journal({"schema_version": 1, "phase": "TERMINAL", "job": current})
        return current

    def _failure_outcome(
        self,
        job: dict[str, Any],
        phase: str,
        diagnostic: dict[str, Any],
        *,
        runner_input: bytes = b"",
        stdout: bytes = b"",
        stderr: bytes = b"",
        private_artifacts: list[tuple[str, bytes]] | None = None,
    ) -> dict[str, Any]:
        failure_input = {
            "schema_version": 1, "job_id": job["job_id"], "fence": job["fence"],
            "attempt_number": job["attempt_number"], "phase": phase,
            "diagnostic": diagnostic,
        }
        event = {
            "new_state": "INFRASTRUCTURE_FAILED",
            "reason_code": ("EVIDENCE_RETENTION_FAILED"
                            if "EvidenceRetentionError" in [diagnostic["error_type"],
                                                            *diagnostic["cause_types"]]
                            else "DISPATCHER_OPERATION_FAILED"),
            "input_digest": _sha256(canonical_json_bytes(failure_input)), "result": None,
        }
        result = {"schema_version": 1, "events": [event]}
        retained_input = runner_input or canonical_json_bytes(failure_input)
        private_record = self._retain_runner_record(
            job,
            retained_input,
            stdout,
            stderr,
            result,
            private_artifacts=private_artifacts,
        )
        return {"events": [event], "private_record": private_record}

    def _recover_expired(self, job: dict[str, Any]) -> dict[str, Any]:
        recovered = self.api.request("POST", "/api/evaluator/recover", {
            "job_id": job["job_id"], "fence": job["fence"],
        })
        if recovered.get("job_id") != job["job_id"] or recovered.get("fence") != job["fence"] + 1:
            raise DispatcherError("expired lease recovery identity changed")
        phase = "TERMINAL" if recovered.get("state") == "INFRASTRUCTURE_FAILED" else "RELEASED"
        self._journal({"schema_version": 1, "phase": phase, "job": recovered})
        return recovered

    def run_once(self) -> dict[str, Any]:
        _ensure_private_directory(self.state_root)
        _ensure_private_directory(self.evidence_root)
        lock_descriptor = os.open(
            self.lock_path,
            os.O_RDWR | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW,
            0o600,
        )
        with os.fdopen(lock_descriptor, "a+b") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise DispatcherError("dispatcher host slot is already held") from exc
            self._verify_runner()
            readiness = self._ensure_readiness(self._ready_material())
            readiness_digest = readiness.get("readiness_digest")
            if not isinstance(readiness_digest, str) or not SHA256_RE.fullmatch(readiness_digest):
                raise DispatcherError("readiness response is invalid")
            journal = self._load_journal()
            if journal is not None and journal["phase"] not in {"TERMINAL", "RELEASED"}:
                job = journal.get("job")
                if not isinstance(job, dict):
                    raise DispatcherError("dispatcher recovery journal has no job")
                status = self._status(job)
                if status.get("terminal"):
                    if journal["phase"] == "TRANSITIONING":
                        pending = journal.get("pending_transition")
                        if (
                            not isinstance(pending, dict)
                            or status.get("transition_request_digest") != _content_digest(
                                "provably.fast/evaluator-transition-request/v1", pending
                            )
                        ):
                            raise DispatcherError(
                                "pending transition no longer matches evaluator state"
                            )
                    self._journal({"schema_version": 1, "phase": "TERMINAL", "job": status})
                    return status
                if status.get("fence") != job.get("fence"):
                    if (
                        status.get("fence") == job.get("fence", 0) + 1
                        and status.get("state") in {"QUEUED", "INFRASTRUCTURE_FAILED"}
                    ):
                        phase = "TERMINAL" if status["state"] == "INFRASTRUCTURE_FAILED" \
                            else "RELEASED"
                        self._journal({"schema_version": 1, "phase": phase, "job": status})
                        return status
                    raise DispatcherError("recovery fence or ownership changed")
                if not isinstance(status.get("lease_expires_at"), int):
                    raise DispatcherError("recovery lease is invalid")
                if status["lease_expires_at"] < int(self.clock() * 1000):
                    return self._recover_expired(job)
                job = {**job, **status}
                if journal["phase"] == "CLAIMED":
                    return {
                        "schema_version": 1,
                        "state": "LEASE_IN_PROGRESS",
                        "job_id": job["job_id"],
                        "fence": job["fence"],
                        "lease_expires_at": job["lease_expires_at"],
                    }
                if journal["phase"] in {"RUNNER_COMPLETE", "TRANSITIONING"}:
                    outcome = journal.get("outcome")
                    if not isinstance(outcome, dict):
                        raise DispatcherError("dispatcher recovery outcome is missing")
                    pending = journal.get("pending_transition") \
                        if journal["phase"] == "TRANSITIONING" else None
                    return self._commit_outcome(
                        job, outcome, int(journal.get("next_event_index", 0)), pending
                    )
            else:
                job = self.api.request("POST", "/api/evaluator/claim", {
                    "lease_seconds": self.config["lease_seconds"],
                    "readiness_digest": readiness_digest,
                })
            if job.get("state") == "NO_JOB":
                return {"schema_version": 1, "state": "NO_JOB"}
            if job.get("deployment_digest") != readiness.get("deployment_digest"):
                raise DispatcherError("claimed job deployment identity changed")
            if job.get("state") not in ACTIVE_STATES or not SAFE_ID_RE.fullmatch(str(job.get("job_id", ""))):
                raise DispatcherError("claim response is invalid")
            self._journal({"schema_version": 1, "phase": "CLAIMED", "job": job})
            try:
                assigned = self.api.request(
                    "GET", f"/api/evaluator/jobs/{job['job_id']}/submission"
                )
                outcome = self._run_fixed_runner(assigned, job)
            except DispatcherError as exc:
                diagnostic = _emit_failure(exc, "RUNNER_OR_ASSIGNMENT")
                evidence = (
                    {
                        "runner_input": exc.runner_input,
                        "stdout": exc.stdout,
                        "stderr": exc.stderr,
                        "private_artifacts": exc.private_artifacts,
                    }
                    if isinstance(exc, RunnerAttemptError)
                    else {}
                )
                outcome = self._failure_outcome(
                    job, "RUNNER_OR_ASSIGNMENT", diagnostic, **evidence
                )
            self._journal({"schema_version": 1, "phase": "RUNNER_COMPLETE",
                           "job": job, "outcome": outcome, "next_event_index": 0})
            return self._commit_outcome(job, outcome)

    def run_forever(self) -> None:
        while True:
            try:
                result = self.run_once()
                if result.get("state") not in {"NO_JOB", "LEASE_IN_PROGRESS"}:
                    continue
            except DispatcherError as exc:
                _emit_failure(exc, "POLL")
                if isinstance(exc, DeploymentChangedError):
                    raise
            time.sleep(min(random.uniform(
                self.config["poll_min_seconds"], self.config["poll_max_seconds"]
            ), min(self.config["lease_seconds"], self.config["readiness_ttl_seconds"]) / 3))

"""Canonical Linux shared-library identity for proof executables."""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any, Mapping


SCHEMA = "provably.fast/executable-runtime-closure/v1"
RUNTIME_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
LDD = Path("/usr/bin/ldd")
LD_CACHE = Path("/etc/ld.so.cache")
MAX_LDD_OUTPUT_BYTES = 1024 * 1024
MAX_LDD_SCRIPT_BYTES = 1024 * 1024
MAX_SHEBANG_BYTES = 4096
MAX_RTLD_ENTRIES = 16


class ExecutableRuntimeError(RuntimeError):
    """An executable's runtime dependency closure is unavailable or ambiguous."""


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _validate_ancestors(path: Path) -> None:
    current = path.resolve(strict=True)
    while True:
        info = current.stat()
        trusted_sticky = bool(
            info.st_uid == 0 and stat.S_ISDIR(info.st_mode) and info.st_mode & stat.S_ISVTX
        )
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid not in {0, os.geteuid()}
                or (info.st_mode & 0o022 and not trusted_sticky)):
            raise ExecutableRuntimeError("runtime file has a mutable or foreign ancestor")
        if current.parent == current:
            return
        current = current.parent


def _file_identity(path: Path, *, executable: bool = False) -> dict[str, Any]:
    if not path.is_absolute():
        raise ExecutableRuntimeError("runtime file path is not absolute")
    try:
        resolved = path.resolve(strict=True)
        info = resolved.stat()
    except OSError as exc:
        raise ExecutableRuntimeError("runtime file is unavailable") from exc
    if (not stat.S_ISREG(info.st_mode) or info.st_uid not in {0, os.geteuid()}
            or info.st_mode & 0o022 or (executable and not os.access(resolved, os.X_OK))):
        raise ExecutableRuntimeError("runtime file is not immutable and operator-owned")
    _validate_ancestors(resolved.parent)
    return {
        "path": str(path), "resolved_path": str(resolved),
        "mode": stat.S_IMODE(info.st_mode), "size": info.st_size,
        "sha256": _sha256(resolved),
    }


def _parse_ldd_output(output: str) -> tuple[list[Path], list[str]]:
    libraries: set[Path] = set()
    virtual: set[str] = set()
    for raw in output.splitlines():
        line = raw.strip()
        if not line:
            continue
        if "=> not found" in line:
            raise ExecutableRuntimeError("runtime dependency is unresolved")
        match = re.search(r"=>\s+(/\S+)", line) or re.match(r"(/\S+)\s+\(", line)
        if match is not None:
            libraries.add(Path(match.group(1)))
            continue
        virtual_match = re.match(r"([A-Za-z0-9_.+-]+)\s+\(", line)
        if virtual_match is not None:
            virtual.add(virtual_match.group(1))
            continue
        if "statically linked" in line or "not a dynamic executable" in line:
            continue
        raise ExecutableRuntimeError("dynamic library inventory returned an unknown record")
    return sorted(libraries), sorted(virtual)


def _run_ldd(ldd: Path, executable: Path) -> tuple[list[Path], list[str], bool]:
    try:
        completed = subprocess.run(
            [str(ldd), str(executable)], stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            timeout=30, check=False,
            env={"PATH": RUNTIME_PATH, "LANG": "C", "LC_ALL": "C"},
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise ExecutableRuntimeError("dynamic library inventory failed") from exc
    combined = f"{completed.stdout}\n{completed.stderr}"
    if len(combined.encode("utf-8", errors="replace")) > MAX_LDD_OUTPUT_BYTES:
        raise ExecutableRuntimeError("dynamic library inventory exceeded its output limit")
    static = "statically linked" in combined or "not a dynamic executable" in combined
    if completed.returncode != 0 and not static:
        raise ExecutableRuntimeError("dynamic library inventory failed")
    paths, virtual = _parse_ldd_output(combined)
    return paths, virtual, static


def _ldd_loader_identities(ldd: Path) -> list[dict[str, Any]]:
    try:
        script = ldd.resolve(strict=True).read_bytes()
    except OSError as exc:
        raise ExecutableRuntimeError("ldd loader inventory is unavailable") from exc
    if len(script) > MAX_LDD_SCRIPT_BYTES:
        raise ExecutableRuntimeError("ldd script exceeds its byte limit")
    try:
        text = script.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ExecutableRuntimeError("ldd script is not ASCII") from exc
    declarations = [
        match.group(1) for line in text.splitlines()
        if (match := re.fullmatch(r'RTLDLIST="([^"]*)"', line)) is not None
    ]
    if len(declarations) != 1:
        raise ExecutableRuntimeError("ldd must declare one static RTLDLIST")
    tokens = declarations[0].split()
    if (not tokens or len(tokens) > MAX_RTLD_ENTRIES or len(set(tokens)) != len(tokens)
            or any(not token.startswith("/") for token in tokens)):
        raise ExecutableRuntimeError("ldd RTLDLIST is invalid")
    identities: list[dict[str, Any]] = []
    for token in tokens:
        path = Path(token)
        identities.append(
            {"path": token, "present": False}
            if not path.exists()
            else {"present": True, **_file_identity(path, executable=True)}
        )
    return identities


def ldd_invocation_identity(ldd: Path = LDD) -> dict[str, Any]:
    """Bind the ldd script, its shebang interpreter, and that runtime closure."""
    ldd_record = _file_identity(ldd, executable=True)
    try:
        with ldd.resolve(strict=True).open("rb") as stream:
            first_line = stream.readline(MAX_SHEBANG_BYTES + 1)
    except OSError as exc:
        raise ExecutableRuntimeError("ldd shebang is unavailable") from exc
    if len(first_line) > MAX_SHEBANG_BYTES or not first_line.endswith(b"\n"):
        raise ExecutableRuntimeError("ldd shebang is missing or too long")
    try:
        shebang = first_line[2:].strip().decode("ascii") if first_line.startswith(b"#!") else ""
    except UnicodeDecodeError as exc:
        raise ExecutableRuntimeError("ldd shebang is not ASCII") from exc
    if not shebang.startswith("/") or any(character.isspace() for character in shebang):
        raise ExecutableRuntimeError("ldd shebang must name one absolute interpreter")
    interpreter = Path(shebang)
    interpreter_record = _file_identity(interpreter, executable=True)
    paths, virtual, static = _run_ldd(ldd, interpreter)
    return {
        "script": ldd_record,
        "interpreter": interpreter_record,
        "interpreter_libraries": [_file_identity(path) for path in paths],
        "interpreter_virtual_dependencies": virtual,
        "interpreter_static": static,
        "runtime_loaders": _ldd_loader_identities(ldd),
    }


def executable_runtime_identity(executable: Path) -> dict[str, Any]:
    """Hash one executable, the resolver inputs, and every resolved shared library."""
    if not sys.platform.startswith("linux"):
        raise ExecutableRuntimeError("executable runtime identity is Linux-only")
    executable_record = _file_identity(executable, executable=True)
    ldd_invocation = ldd_invocation_identity(LDD)
    cache_record = _file_identity(LD_CACHE) if LD_CACHE.exists() else None
    paths, virtual, static = _run_ldd(LDD, executable)
    identity: dict[str, Any] = {
        "schema": SCHEMA,
        "executable": executable_record,
        "ldd_invocation": ldd_invocation,
        "ld_cache": cache_record,
        "libraries": [_file_identity(path) for path in paths],
        "virtual_dependencies": virtual,
        "static": static,
        "runtime_path": RUNTIME_PATH,
    }
    raw = (json.dumps(identity, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
           + "\n").encode("ascii")
    identity["digest"] = hashlib.sha256(raw).hexdigest()
    return identity


def executable_runtime_closure(programs: Mapping[str, Path]) -> dict[str, Any]:
    """Bind named proof-side executables to their exact runtime closures."""
    if not programs or any(not isinstance(name, str) or not name for name in programs):
        raise ExecutableRuntimeError("runtime closure program names are invalid")
    identities = {
        name: executable_runtime_identity(programs[name])
        for name in sorted(programs)
    }
    material = {"schema": SCHEMA, "programs": identities}
    raw = (json.dumps(material, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
           + "\n").encode("ascii")
    return {**material, "digest": hashlib.sha256(raw).hexdigest()}

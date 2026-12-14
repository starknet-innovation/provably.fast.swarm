"""Canonical identity for the isolated Python runtime used by the scorer."""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import sysconfig
from pathlib import Path
from typing import Any

from pvfast_lab.executable_runtime import ExecutableRuntimeError, ldd_invocation_identity


SCHEMA = "provably.fast/python-runtime-closure/v1"
RUNTIME_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
MAX_STDLIB_ENTRIES = 100_000
MAX_STDLIB_BYTES = 8 * 1024**3
_EXCLUDED_ROOT_ENTRIES = {"site-packages", "dist-packages"}


class PythonRuntimeError(RuntimeError):
    """The scorer's interpreter closure is missing, mutable, or ambiguous."""


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _regular_file(path: Path, *, executable: bool = False) -> Path:
    try:
        resolved = path.resolve(strict=True)
        info = resolved.stat()
    except OSError as exc:
        raise PythonRuntimeError("Python runtime file is unavailable") from exc
    if (not stat.S_ISREG(info.st_mode)
            or info.st_uid not in {0, os.geteuid()}
            or info.st_mode & 0o022
            or (executable and not os.access(resolved, os.X_OK))):
        raise PythonRuntimeError("Python runtime file is not immutable and operator-owned")
    return resolved


def _require_owned_entry(info: os.stat_result, *, symlink: bool = False) -> None:
    if info.st_uid not in _trusted_owner_uids() or (not symlink and info.st_mode & 0o022):
        raise PythonRuntimeError("Python runtime entry is not immutable and operator-owned")


def _trusted_owner_uids() -> set[int]:
    return {0, os.geteuid()}


def _tree_identity(root: Path) -> tuple[dict[str, Any], tuple[Path, ...]]:
    try:
        canonical_root = root.resolve(strict=True)
    except OSError as exc:
        raise PythonRuntimeError("Python standard library is unavailable") from exc
    if not canonical_root.is_dir():
        raise PythonRuntimeError("Python standard library is unavailable")
    _require_owned_entry(canonical_root.stat())
    digest = hashlib.sha256()
    entries = 0
    total_bytes = 0
    native_extensions: list[Path] = []
    external_links: dict[str, dict[str, Any]] = {}
    for directory, names, files in os.walk(canonical_root, topdown=True, followlinks=False):
        names[:] = sorted(
            name for name in names
            if not (Path(directory) == canonical_root and name in _EXCLUDED_ROOT_ENTRIES)
        )
        files.sort()
        parent = Path(directory)
        for name in [*names, *files]:
            path = parent / name
            relative = path.relative_to(canonical_root).as_posix()
            try:
                info = path.lstat()
            except OSError as exc:
                raise PythonRuntimeError(
                    "Python standard library changed during inventory"
                ) from exc
            entries += 1
            if entries > MAX_STDLIB_ENTRIES:
                raise PythonRuntimeError("Python standard library exceeds the entry limit")
            if stat.S_ISLNK(info.st_mode):
                _require_owned_entry(info, symlink=True)
                target = os.readlink(path)
                try:
                    resolved = path.resolve(strict=True)
                    resolved.relative_to(canonical_root)
                except ValueError:
                    resolved = _regular_file(path)
                    external_links[str(resolved)] = {
                        "path": str(resolved), "sha256": _sha256(resolved),
                    }
                    if resolved.suffix in {".so", ".dylib"}:
                        native_extensions.append(resolved)
                except OSError as exc:
                    raise PythonRuntimeError(
                        "Python standard library contains a broken link"
                    ) from exc
                record = [relative, "link", stat.S_IMODE(info.st_mode), target]
            elif stat.S_ISDIR(info.st_mode):
                _require_owned_entry(info)
                record = [relative, "dir", stat.S_IMODE(info.st_mode)]
            elif stat.S_ISREG(info.st_mode):
                _require_owned_entry(info)
                total_bytes += info.st_size
                if total_bytes > MAX_STDLIB_BYTES:
                    raise PythonRuntimeError("Python standard library exceeds the byte limit")
                file_digest = _sha256(path)
                record = [relative, "file", stat.S_IMODE(info.st_mode),
                          info.st_size, file_digest]
                if path.suffix in {".so", ".dylib"}:
                    native_extensions.append(path)
            else:
                raise PythonRuntimeError("Python standard library contains a special file")
            digest.update(json.dumps(record, separators=(",", ":"),
                                     ensure_ascii=True).encode("ascii"))
            digest.update(b"\n")
    return ({
        "path": str(canonical_root), "sha256": digest.hexdigest(),
        "entries": entries, "bytes": total_bytes,
        "external_links": [external_links[key] for key in sorted(external_links)],
        "excluded_root_entries": sorted(_EXCLUDED_ROOT_ENTRIES),
    }, tuple(sorted(native_extensions)))


def _ldd_path() -> Path:
    path = Path("/usr/bin/ldd")
    return _regular_file(path, executable=True)


def _dynamic_libraries(programs: tuple[Path, ...], ldd: Path) -> dict[str, str]:
    libraries: dict[str, str] = {}
    for program in programs:
        try:
            completed = subprocess.run(
                [str(ldd), str(program)], stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                timeout=30, check=False,
                env={"PATH": RUNTIME_PATH, "LANG": "C", "LC_ALL": "C"},
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise PythonRuntimeError("Python dynamic library inventory failed") from exc
        combined = f"{completed.stdout}\n{completed.stderr}"
        if completed.returncode != 0:
            if "not a dynamic executable" in combined or "statically linked" in combined:
                continue
            raise PythonRuntimeError("Python dynamic library inventory failed")
        for line in completed.stdout.splitlines():
            match = re.search(r"=>\s+(/\S+)", line) or re.match(r"\s*(/\S+)\s+\(", line)
            if match is None:
                continue
            library = _regular_file(Path(match.group(1)))
            libraries[str(library)] = _sha256(library)
    return dict(sorted(libraries.items()))


def python_runtime_identity() -> dict[str, Any]:
    """Bind the interpreter, isolated stdlib, native modules, and their libraries."""
    if not sys.platform.startswith("linux"):
        raise PythonRuntimeError("the scorer Python identity is Linux-only")
    executable = _regular_file(Path(sys.executable), executable=True)
    roots = {
        Path(path).resolve(strict=True)
        for name, path in sysconfig.get_paths().items()
        if name in {"stdlib", "platstdlib"}
    }
    if not roots:
        raise PythonRuntimeError("Python did not report its standard library")
    stdlib: list[dict[str, Any]] = []
    extensions: set[Path] = set()
    for root in sorted(roots):
        inventory, native = _tree_identity(root)
        stdlib.append(inventory)
        extensions.update(native)
    ldd = _ldd_path()
    identity: dict[str, Any] = {
        "schema": SCHEMA,
        "implementation": sys.implementation.name,
        "cache_tag": sys.implementation.cache_tag,
        "version": sys.version,
        "executable": {"path": str(executable), "sha256": _sha256(executable)},
        "stdlib": stdlib,
        "config": {
            name: sysconfig.get_config_var(name)
            for name in ("SOABI", "EXT_SUFFIX", "MULTIARCH", "LIBDIR", "LDLIBRARY",
                         "VERSION", "ABIFLAGS", "Py_DEBUG")
        },
        "ldd": {"path": str(ldd), "sha256": _sha256(ldd)},
        "ldd_invocation": _ldd_invocation_identity(ldd),
        "dynamic_libraries": _dynamic_libraries(
            tuple(sorted({executable, *extensions})), ldd),
        "runtime_path": RUNTIME_PATH,
    }
    raw = (json.dumps(identity, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
           + "\n").encode("ascii")
    identity["digest"] = hashlib.sha256(raw).hexdigest()
    return identity


def _ldd_invocation_identity(ldd: Path) -> dict[str, Any]:
    try:
        return ldd_invocation_identity(ldd)
    except ExecutableRuntimeError as exc:
        raise PythonRuntimeError("Python ldd invocation identity failed") from exc

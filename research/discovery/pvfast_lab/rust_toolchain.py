"""Canonical identity for the Rust compiler closure used by internal builds."""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
from pathlib import Path
from typing import Any

from pvfast_lab.executable_runtime import ExecutableRuntimeError, ldd_invocation_identity


SCHEMA = "provably.fast/rust-toolchain-closure/v3"
BUILD_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
MAX_SYSROOT_ENTRIES = 100_000
MAX_SYSROOT_BYTES = 16 * 1024**3
_HOST = re.compile(r"host: ([A-Za-z0-9_.-]+)$", re.MULTILINE)
_NATIVE_CPU = re.compile(r"^\s*native\s+-.*\(currently ([^)]+)\)\.?\s*$", re.MULTILINE)
_LINKER_INPUT_NAMES = (
    "Scrt1.o",
    "crt1.o",
    "crtbegin.o",
    "crtbeginS.o",
    "crtbeginT.o",
    "crtend.o",
    "crtendS.o",
    "crti.o",
    "crtn.o",
    "rcrt1.o",
    "libc.a",
    "libc.so",
    "libc_nonshared.a",
    "libdl.a",
    "libdl.so",
    "libgcc.a",
    "libgcc_eh.a",
    "libgcc_s.so",
    "libm.a",
    "libm.so",
    "libmvec.a",
    "libmvec.so",
    "libpthread.a",
    "libpthread.so",
    "libresolv.a",
    "libresolv.so",
    "librt.a",
    "librt.so",
    "libutil.a",
    "libutil.so",
)


class RustToolchainError(RuntimeError):
    """The selected compiler closure is missing, mutable, or ambiguous."""


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _run(argv: list[str]) -> str:
    try:
        completed = subprocess.run(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
            timeout=30,
            env={"PATH": BUILD_PATH, "LANG": "C", "LC_ALL": "C"},
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise RustToolchainError("Rust toolchain identity command failed") from exc
    if completed.returncode != 0 or not completed.stdout.strip():
        raise RustToolchainError("Rust toolchain identity command failed")
    return completed.stdout.strip()


def _regular_file(path: Path, *, executable: bool) -> Path:
    try:
        resolved = path.resolve(strict=True)
        info = resolved.stat()
    except OSError as exc:
        raise RustToolchainError("Rust toolchain executable is unavailable") from exc
    if (not resolved.is_file() or not stat.S_ISREG(info.st_mode)
            or info.st_uid not in {0, os.geteuid()} or info.st_mode & 0o022
            or (executable and not os.access(resolved, os.X_OK))):
        raise RustToolchainError("Rust toolchain executable is unavailable")
    _trusted_ancestors(resolved.parent)
    return resolved


def _trusted_ancestors(path: Path) -> None:
    current = path.resolve(strict=True)
    while True:
        info = current.stat()
        trusted_sticky = bool(
            info.st_uid == 0 and stat.S_ISDIR(info.st_mode) and info.st_mode & stat.S_ISVTX
        )
        if (not current.is_dir() or info.st_uid not in {0, os.geteuid()}
                or (info.st_mode & 0o022 and not trusted_sticky)):
            raise RustToolchainError("Rust toolchain path has a mutable or foreign ancestor")
        if current.parent == current:
            return
        current = current.parent


def _regular_executable(path: Path) -> Path:
    return _regular_file(path, executable=True)


def _path_program(name: str) -> Path:
    selected = shutil.which(name, path=BUILD_PATH)
    if selected is None:
        raise RustToolchainError(f"required build program is unavailable: {name}")
    return _regular_executable(Path(selected))


def _compiler_program(linker: Path, name: str) -> Path:
    selected = _run([str(linker), f"-print-prog-name={name}"])
    candidate = Path(selected)
    if not candidate.is_absolute():
        found = shutil.which(selected, path=BUILD_PATH)
        if found is None:
            raise RustToolchainError(f"compiler helper is unavailable: {name}")
        candidate = Path(found)
    return _regular_executable(candidate)


def _compiler_input(linker: Path, name: str) -> dict[str, Any] | None:
    selected = _run([str(linker), f"-print-file-name={name}"])
    if selected == name:
        return None
    candidate = Path(selected)
    if not candidate.is_absolute():
        raise RustToolchainError("compiler input path is not absolute")
    path = _regular_file(candidate, executable=False)
    info = path.stat()
    return {
        "path": str(path),
        "sha256": _sha256(path),
        "bytes": info.st_size,
        "mode": stat.S_IMODE(info.st_mode),
    }


def _linker_inputs(linker: Path) -> dict[str, Any]:
    specs = _run([str(linker), "-dumpspecs"])
    search_dirs = _run([str(linker), "-print-search-dirs"])
    return {
        "specs_sha256": hashlib.sha256(specs.encode("utf-8")).hexdigest(),
        "specs_bytes": len(specs.encode("utf-8")),
        "search_dirs": search_dirs,
        "files": {
            name: _compiler_input(linker, name)
            for name in _LINKER_INPUT_NAMES
        },
    }


def _native_target_identity(rustc: Path) -> dict[str, Any]:
    """Bind the CPU and features selected by the build's target-cpu=native flag."""
    target_cpus = _run([str(rustc), "--print", "target-cpus"])
    native_match = _NATIVE_CPU.search(target_cpus)
    if native_match is None:
        raise RustToolchainError("rustc did not resolve the native target CPU")
    cfg = sorted(set(_run([
        str(rustc), "--print", "cfg", "-C", "target-cpu=native",
    ]).splitlines()))
    if not cfg:
        raise RustToolchainError("rustc did not report the native target configuration")
    return {
        "cpu": native_match.group(1),
        "cfg": cfg,
    }


def _tree_identity(root: Path) -> dict[str, Any]:
    try:
        canonical_root = root.resolve(strict=True)
    except OSError as exc:
        raise RustToolchainError("Rust sysroot is unavailable") from exc
    if not canonical_root.is_dir():
        raise RustToolchainError("Rust sysroot is unavailable")
    _trusted_ancestors(canonical_root)
    digest = hashlib.sha256()
    entries = 0
    total_bytes = 0
    for directory, names, files in os.walk(canonical_root, topdown=True, followlinks=False):
        names.sort()
        files.sort()
        parent = Path(directory)
        for name in [*names, *files]:
            path = parent / name
            relative = path.relative_to(canonical_root).as_posix()
            try:
                info = path.lstat()
            except OSError as exc:
                raise RustToolchainError("Rust sysroot changed while it was inventoried") from exc
            entries += 1
            if entries > MAX_SYSROOT_ENTRIES:
                raise RustToolchainError("Rust sysroot exceeds the identity entry limit")
            if info.st_uid not in {0, os.geteuid()} or (
                not stat.S_ISLNK(info.st_mode) and info.st_mode & 0o022
            ):
                raise RustToolchainError("Rust sysroot contains a mutable or foreign entry")
            if stat.S_ISLNK(info.st_mode):
                target = os.readlink(path)
                try:
                    resolved = path.resolve(strict=True)
                    resolved.relative_to(canonical_root)
                except (OSError, ValueError) as exc:
                    raise RustToolchainError("Rust sysroot contains an external link") from exc
                record = [relative, "link", stat.S_IMODE(info.st_mode), target]
            elif stat.S_ISDIR(info.st_mode):
                record = [relative, "dir", stat.S_IMODE(info.st_mode)]
            elif stat.S_ISREG(info.st_mode):
                total_bytes += info.st_size
                if total_bytes > MAX_SYSROOT_BYTES:
                    raise RustToolchainError("Rust sysroot exceeds the identity byte limit")
                record = [relative, "file", stat.S_IMODE(info.st_mode), info.st_size, _sha256(path)]
            else:
                raise RustToolchainError("Rust sysroot contains a special file")
            digest.update(json.dumps(record, separators=(",", ":"), ensure_ascii=True).encode("ascii"))
            digest.update(b"\n")
    return {"path": str(canonical_root), "sha256": digest.hexdigest(),
            "entries": entries, "bytes": total_bytes}


def _dynamic_libraries(programs: dict[str, Path], ldd: Path) -> dict[str, str]:
    libraries: dict[str, str] = {}
    for program in programs.values():
        completed = subprocess.run(
            [str(ldd), str(program)], stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            timeout=30, check=False,
            env={"PATH": BUILD_PATH, "LANG": "C", "LC_ALL": "C"},
        )
        combined = f"{completed.stdout}\n{completed.stderr}"
        if completed.returncode != 0:
            if "not a dynamic executable" in combined or "statically linked" in combined:
                continue
            raise RustToolchainError("dynamic library inventory failed")
        for line in completed.stdout.splitlines():
            match = re.search(r"=>\s+(/\S+)", line) or re.match(r"\s*(/\S+)\s+\(", line)
            if match is None:
                continue
            library = _regular_file(Path(match.group(1)), executable=False)
            libraries[str(library)] = _sha256(library)
    return dict(sorted(libraries.items()))


def rust_toolchain_identity(cargo: Path, rustc: Path) -> dict[str, Any]:
    """Bind the compiler, sysroot, linker inputs, helpers, and loaded libraries."""
    cargo = _regular_executable(cargo)
    rustc = _regular_executable(rustc)
    rustc_verbose = _run([str(rustc), "-vV"])
    host_match = _HOST.search(rustc_verbose)
    if host_match is None:
        raise RustToolchainError("rustc did not report a host target")
    sysroot = Path(_run([str(rustc), "--print", "sysroot"]))
    linker = _path_program("cc")
    ldd = _path_program("ldd")
    programs = {
        "cargo": cargo,
        "rustc": rustc,
        "linker": linker,
        "linker_driver": _compiler_program(linker, "collect2"),
        "assembler": _compiler_program(linker, "as"),
        "link_editor": _compiler_program(linker, "ld"),
        "ldd": ldd,
    }
    program_identity = {
        name: {"path": str(path), "sha256": _sha256(path)}
        for name, path in sorted(programs.items())
    }
    identity: dict[str, Any] = {
        "schema": SCHEMA,
        "host": host_match.group(1),
        "native_target": _native_target_identity(rustc),
        "rustc_verbose": rustc_verbose,
        "cargo_version": _run([str(cargo), "-V"]),
        "sysroot": _tree_identity(sysroot),
        "programs": program_identity,
        "ldd_invocation": _ldd_invocation_identity(ldd),
        "linker_inputs": _linker_inputs(linker),
        "dynamic_libraries": _dynamic_libraries(programs, ldd),
        "build_path": BUILD_PATH,
    }
    raw = (json.dumps(identity, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
           + "\n").encode("ascii")
    identity["digest"] = hashlib.sha256(raw).hexdigest()
    return identity


def _ldd_invocation_identity(ldd: Path) -> dict[str, Any]:
    try:
        return ldd_invocation_identity(ldd)
    except ExecutableRuntimeError as exc:
        raise RustToolchainError("ldd invocation identity failed") from exc

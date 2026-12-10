"""Canonical identity for the offline Cargo cache used by candidate builds."""
from __future__ import annotations

import hashlib
import json
import os
import stat
from pathlib import Path
from typing import Any


SCHEMA = "provably.fast/cargo-cache-closure/v1"
MAX_ENTRIES = 500_000
MAX_BYTES = 64 * 1024**3


class CargoCacheError(RuntimeError):
    """The offline dependency cache is missing, mutable, or ambiguous."""


def _trusted_ancestor(info: os.stat_result) -> bool:
    if info.st_uid not in {0, os.geteuid()}:
        return False
    writable = bool(info.st_mode & 0o022)
    return not writable or bool(info.st_uid == 0 and info.st_mode & stat.S_ISVTX)


def _check_ancestors(path: Path) -> None:
    current = path
    while True:
        try:
            info = current.lstat()
        except OSError as exc:
            raise CargoCacheError("Cargo cache path is unavailable") from exc
        if not stat.S_ISDIR(info.st_mode) or not _trusted_ancestor(info):
            raise CargoCacheError("Cargo cache path is not evaluator-owned and immutable")
        if current.parent == current:
            return
        current = current.parent


def cargo_cache_identity(root: Path) -> dict[str, Any]:
    """Hash every offline registry and Git-cache byte used by Cargo."""
    try:
        canonical = root.resolve(strict=True)
    except OSError as exc:
        raise CargoCacheError("Cargo cache is unavailable") from exc
    _check_ancestors(canonical)
    digest = hashlib.sha256()
    entries = 0
    total_bytes = 0
    subtrees: list[str] = []
    for name in ("registry", "git"):
        subtree = canonical / name
        if not subtree.exists():
            continue
        if subtree.is_symlink() or not subtree.is_dir():
            raise CargoCacheError("Cargo cache subtree is not a regular directory")
        subtrees.append(name)
        for directory, names, files in os.walk(subtree, topdown=True, followlinks=False):
            names.sort()
            files.sort()
            parent = Path(directory)
            for entry_name in [*names, *files]:
                path = parent / entry_name
                relative = path.relative_to(canonical).as_posix()
                try:
                    info = path.lstat()
                except OSError as exc:
                    raise CargoCacheError("Cargo cache changed during inventory") from exc
                entries += 1
                if entries > MAX_ENTRIES:
                    raise CargoCacheError("Cargo cache exceeds the entry limit")
                if stat.S_ISLNK(info.st_mode):
                    raise CargoCacheError("Cargo cache contains an unsupported symlink")
                if info.st_uid not in {0, os.geteuid()} or info.st_mode & 0o022:
                    raise CargoCacheError("Cargo cache entry is not evaluator-owned and immutable")
                if stat.S_ISDIR(info.st_mode):
                    record: list[Any] = [relative, "dir", stat.S_IMODE(info.st_mode)]
                elif stat.S_ISREG(info.st_mode):
                    total_bytes += info.st_size
                    if total_bytes > MAX_BYTES:
                        raise CargoCacheError("Cargo cache exceeds the byte limit")
                    file_digest = hashlib.sha256()
                    try:
                        with path.open("rb") as stream:
                            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                                file_digest.update(chunk)
                    except OSError as exc:
                        raise CargoCacheError("Cargo cache changed during inventory") from exc
                    after = path.lstat()
                    if (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns) != (
                        info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns
                    ):
                        raise CargoCacheError("Cargo cache changed during inventory")
                    record = [relative, "file", stat.S_IMODE(info.st_mode),
                              info.st_size, file_digest.hexdigest()]
                else:
                    raise CargoCacheError("Cargo cache contains a special file")
                digest.update(json.dumps(record, separators=(",", ":"),
                                         ensure_ascii=True).encode("ascii"))
                digest.update(b"\n")
    if not subtrees:
        raise CargoCacheError("Cargo cache has no offline registry or Git data")
    identity: dict[str, Any] = {
        "schema": SCHEMA,
        "path": str(canonical),
        "subtrees": subtrees,
        "entries": entries,
        "bytes": total_bytes,
        "tree_sha256": digest.hexdigest(),
    }
    raw = (json.dumps(identity, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
           + "\n").encode("ascii")
    identity["digest"] = hashlib.sha256(raw).hexdigest()
    return identity

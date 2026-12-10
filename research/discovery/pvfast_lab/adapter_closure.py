"""Content-addressed runtime closure for preregistered model adapters.

The experiment operator names every directory or individual file that the
adapter needs at runtime. Each dependency is retained and re-derived
before and after dispatch.  This is reproducibility evidence, not a sandbox:
the operator remains responsible for supplying a complete set of roots and a
supervised runtime that cannot mutate them while it executes.
"""
from __future__ import annotations

import ctypes
import errno
import hashlib
import hmac
import os
import re
import stat
import sys
from pathlib import Path, PurePosixPath
from typing import Any, Iterable

from .research_context import canonical_json_bytes

ADAPTER_CLOSURE_SCHEMA = "provably.fast/adapter-dependency-closure/v1"
ADAPTER_CLOSURE_ASSERTION = "OPERATOR_DECLARED_COMPLETE_RUNTIME_ROOTS"
MAX_CLOSURE_ROOTS = 16
MAX_CLOSURE_ENTRIES = 50_000
MAX_CLOSURE_FILE_BYTES = 512 * 1024 * 1024
MAX_CLOSURE_TOTAL_BYTES = 4 * 1024 * 1024 * 1024
SHA256_RE = re.compile(r"[0-9a-f]{64}")
MAX_EXTENDED_ATTRIBUTE_LIST_BYTES = 64 * 1024
MAX_EXTENDED_ATTRIBUTES = 1024
try:
    _FLISTXATTR = ctypes.CDLL(None, use_errno=True).flistxattr
    _FLISTXATTR.restype = ctypes.c_ssize_t
    if sys.platform == "darwin":
        _FLISTXATTR.argtypes = [
            ctypes.c_int,
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_int,
        ]
    elif sys.platform.startswith("linux"):
        _FLISTXATTR.argtypes = [
            ctypes.c_int,
            ctypes.c_void_p,
            ctypes.c_size_t,
        ]
except (AttributeError, OSError):
    _FLISTXATTR = None


class AdapterClosureError(ValueError):
    def __init__(self, reason_code: str, detail: str) -> None:
        super().__init__(detail)
        self.reason_code = reason_code


def _require(condition: Any, reason_code: str, detail: str) -> None:
    if not condition:
        raise AdapterClosureError(reason_code, detail)


def _flistxattr(descriptor: int, buffer: Any, size: int) -> int:
    ctypes.set_errno(0)
    if sys.platform == "darwin":
        result = _FLISTXATTR(descriptor, buffer, size, 0)
    elif sys.platform.startswith("linux"):
        result = _FLISTXATTR(descriptor, buffer, size)
    else:
        raise AdapterClosureError(
            "ADAPTER_CLOSURE_UNAVAILABLE",
            "adapter closure extended-metadata inspection is unsupported on this host",
        )
    if result < 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))
    return int(result)


def _extended_attribute_names(descriptor: int) -> tuple[bytes, ...]:
    if _FLISTXATTR is None:
        raise AdapterClosureError(
            "ADAPTER_CLOSURE_UNAVAILABLE",
            "adapter closure cannot inspect extended metadata",
        )
    for _ in range(3):
        try:
            size = _flistxattr(descriptor, None, 0)
            _require(
                size <= MAX_EXTENDED_ATTRIBUTE_LIST_BYTES,
                "ADAPTER_CLOSURE_UNSUPPORTED_METADATA",
                "adapter dependency extended-attribute list is too large",
            )
            if size == 0:
                return ()
            buffer = ctypes.create_string_buffer(size)
            used = _flistxattr(descriptor, buffer, size)
        except OSError as exc:
            if exc.errno == errno.ERANGE:
                continue
            raise AdapterClosureError(
                "ADAPTER_CLOSURE_UNAVAILABLE",
                "adapter closure cannot inspect extended metadata",
            ) from exc
        if used == 0:
            return ()
        _require(
            used <= size and buffer.raw[used - 1:used] == b"\0",
            "ADAPTER_CLOSURE_UNAVAILABLE",
            "adapter closure received a malformed extended-attribute list",
        )
        names = tuple(buffer.raw[:used].removesuffix(b"\0").split(b"\0"))
        _require(
            len(names) <= MAX_EXTENDED_ATTRIBUTES
            and all(name and b"\0" not in name for name in names),
            "ADAPTER_CLOSURE_UNSUPPORTED_METADATA",
            "adapter dependency has too many extended attributes",
        )
        return names
    raise AdapterClosureError(
        "ADAPTER_CLOSURE_CHANGED",
        "adapter dependency extended attributes changed during inspection",
    )


# Invariant: the complete descriptor-based extended-attribute name list is
# inspected and must be empty before a dependency enters the hashed closure.
def _require_plain_metadata(descriptor: int) -> None:
    names = _extended_attribute_names(descriptor)
    _require(
        not names,
        "ADAPTER_CLOSURE_UNSUPPORTED_METADATA",
        "adapter dependencies with extended attributes are not supported",
    )


def _exact_keys(value: Any, expected: set[str], context: str) -> dict[str, Any]:
    _require(isinstance(value, dict), "ADAPTER_CLOSURE_INVALID", f"{context} must be an object")
    missing = expected - value.keys()
    unknown = value.keys() - expected
    _require(
        not missing and not unknown,
        "ADAPTER_CLOSURE_INVALID",
        f"{context} keys mismatch; missing={sorted(missing)}, unknown={sorted(unknown)}",
    )
    return value


def _canonical_root(path: Path) -> Path:
    _require(path.is_absolute(), "ADAPTER_CLOSURE_INVALID", "adapter root must be absolute")
    try:
        resolved = path.resolve(strict=True)
    except OSError as exc:
        raise AdapterClosureError(
            "ADAPTER_CLOSURE_UNAVAILABLE", "adapter root cannot be resolved"
        ) from exc
    _require(
        resolved == path and path.is_dir() and not path.is_symlink(),
        "ADAPTER_CLOSURE_INVALID",
        "adapter root must be a canonical, non-symlink directory",
    )
    return resolved


# Invariant: every root component is opened without following symlinks; the
# resulting descriptor, not a later pathname lookup, anchors both inventories.
def _open_directory_tree(root: Path) -> int:
    _require(
        hasattr(os, "O_DIRECTORY") and hasattr(os, "O_NOFOLLOW"),
        "ADAPTER_CLOSURE_UNAVAILABLE",
        "adapter closure requires no-follow directory descriptors",
    )
    flags = os.O_RDONLY
    flags |= os.O_DIRECTORY | os.O_NOFOLLOW
    descriptor: int | None = None
    try:
        descriptor = os.open("/", flags)
        for component in root.parts[1:]:
            child = os.open(component, flags, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
        metadata = os.fstat(descriptor)
        _require(
            stat.S_ISDIR(metadata.st_mode),
            "ADAPTER_CLOSURE_INVALID",
            "adapter root must remain a directory",
        )
        return descriptor
    except (OSError, AdapterClosureError) as exc:
        if descriptor is not None:
            os.close(descriptor)
        if isinstance(exc, AdapterClosureError):
            raise
        raise AdapterClosureError(
            "ADAPTER_CLOSURE_UNAVAILABLE",
            "adapter root cannot be opened without following symbolic links",
        ) from exc


# Invariant: the declared pathname must continue to name the anchored root inode
# throughout traversal; rename-and-replace invalidates the closure.
def _require_path_names_descriptor(root: Path, descriptor: int) -> os.stat_result:
    try:
        opened = os.fstat(descriptor)
        named = os.stat(root, follow_symlinks=False)
    except OSError as exc:
        raise AdapterClosureError(
            "ADAPTER_CLOSURE_UNAVAILABLE", "adapter root cannot be inspected"
        ) from exc
    _require(
        stat.S_ISDIR(named.st_mode)
        and (named.st_dev, named.st_ino) == (opened.st_dev, opened.st_ino),
        "ADAPTER_CLOSURE_CHANGED",
        "adapter root pathname changed during traversal",
    )
    return opened


# Invariant: the digest and both metadata observations describe one opened
# regular-file descriptor; pathname replacement cannot substitute its bytes.
def _entry(
    directory_fd: int,
    name: str,
    relative: str,
    *,
    max_bytes: int = MAX_CLOSURE_FILE_BYTES,
    identity_out: list[tuple[int, int]] | None = None,
) -> dict[str, Any]:
    flags = os.O_RDONLY | os.O_NONBLOCK
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(name, flags, dir_fd=directory_fd)
    except OSError as exc:
        raise AdapterClosureError(
            "ADAPTER_CLOSURE_UNAVAILABLE",
            "adapter dependency cannot be opened safely; symbolic-link replacement or unavailability",
        ) from exc
    try:
        metadata = os.fstat(descriptor)
        _require(
            stat.S_ISREG(metadata.st_mode),
            "ADAPTER_CLOSURE_INVALID",
            "adapter closure may contain only regular files and directories",
        )
        _require_plain_metadata(descriptor)
        _require(
            metadata.st_size <= min(MAX_CLOSURE_FILE_BYTES, max_bytes),
            "ADAPTER_CLOSURE_TOO_LARGE",
            "adapter dependency exceeds the per-file byte limit",
        )
        digest = hashlib.sha256()
        with os.fdopen(descriptor, "rb", closefd=False) as handle:
            while chunk := handle.read(1024 * 1024):
                digest.update(chunk)
        after = os.fstat(descriptor)
        _require_plain_metadata(descriptor)
    except OSError as exc:
        raise AdapterClosureError(
            "ADAPTER_CLOSURE_UNAVAILABLE", "adapter dependency cannot be read"
        ) from exc
    finally:
        os.close(descriptor)
    _require(
        (
            metadata.st_dev,
            metadata.st_ino,
            metadata.st_size,
            metadata.st_mtime_ns,
            metadata.st_ctime_ns,
            metadata.st_uid,
            metadata.st_gid,
        )
        == (
            after.st_dev,
            after.st_ino,
            after.st_size,
            after.st_mtime_ns,
            after.st_ctime_ns,
            after.st_uid,
            after.st_gid,
        ),
        "ADAPTER_CLOSURE_CHANGED",
        "adapter dependency changed while hashing",
    )
    if identity_out is not None:
        identity_out.append((after.st_dev, after.st_ino))
    return {
        "path": relative,
        "kind": "FILE",
        "sha256": digest.hexdigest(),
        "size": metadata.st_size,
        "mode": stat.S_IMODE(metadata.st_mode),
        "uid": metadata.st_uid,
        "gid": metadata.st_gid,
    }


# Invariant: every declared subtree is traversed completely with bounded
# descriptor use, or closure construction fails without an inventory.
def _inventory_root_pass(
    root: Path, root_fd: int, *, max_entries: int, max_bytes: int
) -> dict[str, Any]:
    entries: list[dict[str, Any]] = []
    total_bytes = 0
    root_mode = stat.S_IMODE(os.fstat(root_fd).st_mode)

    def traversal_failed(error: OSError) -> None:
        raise AdapterClosureError(
            "ADAPTER_CLOSURE_UNAVAILABLE", "adapter dependency tree cannot be traversed"
        ) from error

    try:
        for current, directory_names, file_names, directory_fd in os.fwalk(
            ".",
            follow_symlinks=False,
            onerror=traversal_failed,
            dir_fd=root_fd,
        ):
            directory_names.sort()
            file_names.sort()
            current_path = Path(current)
            current_metadata = os.fstat(directory_fd)
            _require(
                stat.S_ISDIR(current_metadata.st_mode),
                "ADAPTER_CLOSURE_INVALID",
                "adapter closure traversal left its directory tree",
            )
            _require_plain_metadata(directory_fd)
            for name in directory_names:
                try:
                    child_metadata = os.stat(
                        name, dir_fd=directory_fd, follow_symlinks=False
                    )
                except OSError as exc:
                    raise AdapterClosureError(
                        "ADAPTER_CLOSURE_UNAVAILABLE",
                        "adapter dependency directory cannot be inspected",
                    ) from exc
                _require(
                    not stat.S_ISLNK(child_metadata.st_mode),
                    "ADAPTER_CLOSURE_INVALID",
                    "adapter closure cannot contain symbolic-link directories",
                )
                _require(
                    stat.S_ISDIR(child_metadata.st_mode),
                    "ADAPTER_CLOSURE_INVALID",
                    "adapter closure may contain only regular files and directories",
                )
                entries.append(
                    {
                        "path": (current_path / name).as_posix(),
                        "kind": "DIRECTORY",
                        "sha256": None,
                        "size": 0,
                        "mode": stat.S_IMODE(child_metadata.st_mode),
                        "uid": child_metadata.st_uid,
                        "gid": child_metadata.st_gid,
                    }
                )
                _require(
                    len(entries) <= max_entries,
                    "ADAPTER_CLOSURE_TOO_LARGE",
                    "adapter closure exceeds the entry-count limit",
                )
            for name in file_names:
                relative = (current_path / name).as_posix()
                item = _entry(
                    directory_fd,
                    name,
                    relative,
                    max_bytes=max_bytes - total_bytes,
                )
                entries.append(item)
                total_bytes += item["size"]
                _require(
                    len(entries) <= max_entries,
                    "ADAPTER_CLOSURE_TOO_LARGE",
                    "adapter closure exceeds the entry-count limit",
                )
                _require(
                    total_bytes <= max_bytes,
                    "ADAPTER_CLOSURE_TOO_LARGE",
                    "adapter closure exceeds the total-byte limit",
                )
    except OSError as exc:
        raise AdapterClosureError(
            "ADAPTER_CLOSURE_UNAVAILABLE", "adapter dependency tree cannot be inspected"
        ) from exc
    entries.sort(key=lambda item: item["path"])
    root_metadata = os.fstat(root_fd)
    digest = hashlib.sha256(canonical_json_bytes({
        "mode": root_mode,
        "uid": root_metadata.st_uid,
        "gid": root_metadata.st_gid,
        "entries": entries,
    })).hexdigest()
    return {
        "path": str(root),
        "mode": root_mode,
        "uid": root_metadata.st_uid,
        "gid": root_metadata.st_gid,
        "entries": entries,
        "file_count": sum(item["kind"] == "FILE" for item in entries),
        "directory_count": sum(item["kind"] == "DIRECTORY" for item in entries),
        "total_bytes": total_bytes,
        "digest": digest,
    }


def _inventory_root(
    root: Path, *, max_entries: int, max_bytes: int
) -> dict[str, Any]:
    root = _canonical_root(root)
    root_fd = _open_directory_tree(root)
    try:
        before = _require_path_names_descriptor(root, root_fd)
        first = _inventory_root_pass(
            root, root_fd, max_entries=max_entries, max_bytes=max_bytes
        )
        second = _inventory_root_pass(
            root, root_fd, max_entries=max_entries, max_bytes=max_bytes
        )
        after = _require_path_names_descriptor(root, root_fd)
    except OSError as exc:
        raise AdapterClosureError(
            "ADAPTER_CLOSURE_UNAVAILABLE", "adapter root cannot be inspected"
        ) from exc
    finally:
        os.close(root_fd)
    _require(
        (
            before.st_dev,
            before.st_ino,
            before.st_mode,
            before.st_mtime_ns,
            before.st_ctime_ns,
            before.st_uid,
            before.st_gid,
        )
        == (
            after.st_dev,
            after.st_ino,
            after.st_mode,
            after.st_mtime_ns,
            after.st_ctime_ns,
            after.st_uid,
            after.st_gid,
        ),
        "ADAPTER_CLOSURE_CHANGED",
        "adapter dependency root changed during traversal",
    )
    _require(
        canonical_json_bytes(first) == canonical_json_bytes(second),
        "ADAPTER_CLOSURE_CHANGED",
        "adapter dependency tree changed during traversal",
    )
    return second


# Invariant: both file reads and the final pathname resolve to one stable
# device/inode identity beneath the still-open, revalidated parent descriptor.
def _inventory_file(path: Path) -> dict[str, Any]:
    _require(path.is_absolute(), "ADAPTER_CLOSURE_INVALID", "adapter file must be absolute")
    try:
        resolved = path.resolve(strict=True)
    except OSError as exc:
        raise AdapterClosureError(
            "ADAPTER_CLOSURE_UNAVAILABLE", "adapter file cannot be resolved"
        ) from exc
    _require(
        resolved == path and path.is_file() and not path.is_symlink(),
        "ADAPTER_CLOSURE_INVALID",
        "adapter file must be a canonical, non-symlink regular file",
    )
    parent_fd = _open_directory_tree(path.parent)
    try:
        _require_path_names_descriptor(path.parent, parent_fd)
        first = _entry(parent_fd, path.name, str(path))
        second_identity: list[tuple[int, int]] = []
        second = _entry(
            parent_fd,
            path.name,
            str(path),
            identity_out=second_identity,
        )
        named = os.stat(path.name, dir_fd=parent_fd, follow_symlinks=False)
        _require_path_names_descriptor(path.parent, parent_fd)
    except OSError as exc:
        raise AdapterClosureError(
            "ADAPTER_CLOSURE_UNAVAILABLE",
            "adapter dependency file cannot be inspected safely",
        ) from exc
    finally:
        os.close(parent_fd)
    _require(
        canonical_json_bytes(first) == canonical_json_bytes(second)
        and stat.S_ISREG(named.st_mode)
        and second_identity == [(named.st_dev, named.st_ino)]
        and first["mode"] == stat.S_IMODE(named.st_mode)
        and first["uid"] == named.st_uid
        and first["gid"] == named.st_gid
        and first["size"] == named.st_size,
        "ADAPTER_CLOSURE_CHANGED",
        "adapter dependency file changed during inventory",
    )
    return first


def build_adapter_dependency_closure(roots: Iterable[Path]) -> dict[str, Any]:
    paths = sorted({str(Path(root)) for root in roots})
    _require(
        0 < len(paths) <= MAX_CLOSURE_ROOTS,
        "ADAPTER_CLOSURE_INVALID",
        "adapter closure requires a bounded non-empty root set",
    )
    directory_paths: list[Path] = []
    file_paths: list[Path] = []
    for path_text in paths:
        path = Path(path_text)
        try:
            resolved = path.resolve(strict=True)
        except OSError as exc:
            raise AdapterClosureError(
                "ADAPTER_CLOSURE_UNAVAILABLE", "adapter dependency cannot be resolved"
            ) from exc
        _require(
            resolved == path and not path.is_symlink(),
            "ADAPTER_CLOSURE_INVALID",
            "adapter dependencies must be canonical and non-symlink paths",
        )
        if path.is_dir():
            directory_paths.append(path)
        elif path.is_file():
            file_paths.append(path)
        else:
            raise AdapterClosureError(
                "ADAPTER_CLOSURE_INVALID",
                "adapter dependencies must be regular files or directories",
            )
    retained_roots: list[dict[str, Any]] = []
    total_entries = 0
    total_bytes = 0
    for path in directory_paths:
        _require(
            total_entries < MAX_CLOSURE_ENTRIES
            and total_bytes < MAX_CLOSURE_TOTAL_BYTES,
            "ADAPTER_CLOSURE_TOO_LARGE",
            "adapter closure exhausted its aggregate inventory budget",
        )
        retained = _inventory_root(
            path,
            max_entries=MAX_CLOSURE_ENTRIES - total_entries,
            max_bytes=MAX_CLOSURE_TOTAL_BYTES - total_bytes,
        )
        retained_roots.append(retained)
        total_entries += len(retained["entries"])
        total_bytes += retained["total_bytes"]
    retained_files: list[dict[str, Any]] = []
    for path in file_paths:
        if any(path.is_relative_to(root) for root in directory_paths):
            continue
        _require(
            total_entries < MAX_CLOSURE_ENTRIES,
            "ADAPTER_CLOSURE_TOO_LARGE",
            "adapter closure exceeds the aggregate entry-count limit",
        )
        retained = _inventory_file(path)
        _require(
            retained["size"] <= MAX_CLOSURE_TOTAL_BYTES - total_bytes,
            "ADAPTER_CLOSURE_TOO_LARGE",
            "adapter closure exceeds the aggregate byte limit",
        )
        retained_files.append(retained)
        total_entries += 1
        total_bytes += retained["size"]
    value = {
        "schema": ADAPTER_CLOSURE_SCHEMA,
        "completeness_assertion": ADAPTER_CLOSURE_ASSERTION,
        "roots": retained_roots,
        "files": retained_files,
        "digest": hashlib.sha256(
            canonical_json_bytes({"roots": retained_roots, "files": retained_files})
        ).hexdigest(),
    }
    return validate_adapter_dependency_closure(value)


def validate_adapter_dependency_closure(value: Any) -> dict[str, Any]:
    closure = _exact_keys(
        value,
        {"schema", "completeness_assertion", "roots", "files", "digest"},
        "adapter closure",
    )
    _require(
        closure["schema"] == ADAPTER_CLOSURE_SCHEMA
        and closure["completeness_assertion"] == ADAPTER_CLOSURE_ASSERTION,
        "ADAPTER_CLOSURE_INVALID",
        "adapter closure uses an unsupported contract",
    )
    roots = closure["roots"]
    _require(
        isinstance(roots, list),
        "ADAPTER_CLOSURE_INVALID",
        "adapter closure roots must be a list",
    )
    files = closure["files"]
    _require(
        isinstance(files, list)
        and 0 < len(roots) + len(files) <= MAX_CLOSURE_ROOTS,
        "ADAPTER_CLOSURE_INVALID",
        "adapter closure dependencies must be a bounded non-empty list",
    )
    root_paths: list[str] = []
    total_entries = 0
    total_bytes = 0
    file_paths: list[str] = []
    for item in files:
        item = _exact_keys(
            item,
            {"path", "kind", "sha256", "size", "mode", "uid", "gid"},
            "closure file",
        )
        _require(
            isinstance(item["path"], str)
            and item["path"].startswith("/")
            and len(item["path"]) <= 2000
            and os.path.normpath(item["path"]) == item["path"]
            and all(ord(character) >= 32 and ord(character) != 127 for character in item["path"]),
            "ADAPTER_CLOSURE_INVALID",
            "closure file path must be bounded, canonical, and absolute",
        )
        _require(
            item["kind"] == "FILE"
            and isinstance(item["sha256"], str)
            and SHA256_RE.fullmatch(item["sha256"]) is not None
            and type(item["size"]) is int
            and 0 <= item["size"] <= MAX_CLOSURE_FILE_BYTES
            and type(item["mode"]) is int
            and 0 <= item["mode"] <= 0o7777
            and type(item["uid"]) is int
            and type(item["gid"]) is int
            and 0 <= item["uid"] < 2 ** 32
            and 0 <= item["gid"] < 2 ** 32,
            "ADAPTER_CLOSURE_INVALID",
            "closure file metadata is invalid",
        )
        file_paths.append(item["path"])
        total_entries += 1
        total_bytes += item["size"]
    _require(
        file_paths == sorted(set(file_paths)),
        "ADAPTER_CLOSURE_INVALID",
        "closure files must be sorted and unique",
    )
    for root in roots:
        root = _exact_keys(
            root,
            {
                "path", "mode", "uid", "gid", "entries", "file_count",
                "directory_count", "total_bytes", "digest",
            },
            "closure root",
        )
        _require(
            isinstance(root["path"], str)
            and root["path"].startswith("/")
            and len(root["path"]) <= 2000,
            "ADAPTER_CLOSURE_INVALID",
            "closure root path must be bounded and absolute",
        )
        _require(
            all(
                ord(character) >= 32 and ord(character) != 127
                for character in root["path"]
            ),
            "ADAPTER_CLOSURE_INVALID",
            "closure root path contains control characters",
        )
        _require(
            os.path.normpath(root["path"]) == root["path"]
            and all(part not in {".", ".."} for part in Path(root["path"]).parts),
            "ADAPTER_CLOSURE_INVALID",
            "closure root path must be canonical",
        )
        root_paths.append(root["path"])
        _require(
            type(root["mode"]) is int and 0 <= root["mode"] <= 0o7777,
            "ADAPTER_CLOSURE_INVALID",
            "closure root mode is invalid",
        )
        _require(
            type(root["uid"]) is int
            and type(root["gid"]) is int
            and 0 <= root["uid"] < 2 ** 32
            and 0 <= root["gid"] < 2 ** 32,
            "ADAPTER_CLOSURE_INVALID",
            "closure root ownership is invalid",
        )
        entries = root["entries"]
        _require(
            isinstance(entries, list)
            and len(entries) <= MAX_CLOSURE_ENTRIES - total_entries,
            "ADAPTER_CLOSURE_INVALID",
            "closure root entries must fit the remaining aggregate bound",
        )
        paths: list[str] = []
        root_bytes = 0
        file_count = 0
        directory_count = 0
        for entry in entries:
            entry = _exact_keys(
                entry,
                {"path", "kind", "sha256", "size", "mode", "uid", "gid"},
                "closure entry",
            )
            relative = entry["path"]
            _require(
                isinstance(relative, str)
                and relative
                and len(relative) <= 2000
                and not PurePosixPath(relative).is_absolute()
                and all(
                    ord(character) >= 32 and ord(character) != 127
                    for character in relative
                )
                and all(part not in {"", ".", ".."} for part in PurePosixPath(relative).parts),
                "ADAPTER_CLOSURE_INVALID",
                "closure entry path must be normalized and relative",
            )
            _require(
                isinstance(entry["kind"], str)
                and entry["kind"] in {"FILE", "DIRECTORY"},
                "ADAPTER_CLOSURE_INVALID",
                "closure entry kind is invalid",
            )
            if entry["kind"] == "FILE":
                _require(
                    isinstance(entry["sha256"], str)
                    and SHA256_RE.fullmatch(entry["sha256"]) is not None,
                    "ADAPTER_CLOSURE_INVALID",
                    "closure file digest must be lowercase sha256",
                )
                file_count += 1
            else:
                _require(
                    entry["sha256"] is None and entry["size"] == 0,
                    "ADAPTER_CLOSURE_INVALID",
                    "closure directory must not claim file bytes",
                )
                directory_count += 1
            _require(
                type(entry["size"]) is int and 0 <= entry["size"] <= MAX_CLOSURE_FILE_BYTES,
                "ADAPTER_CLOSURE_INVALID",
                "closure entry size is invalid",
            )
            _require(
                type(entry["mode"]) is int and 0 <= entry["mode"] <= 0o7777,
                "ADAPTER_CLOSURE_INVALID",
                "closure entry mode is invalid",
            )
            _require(
                type(entry["uid"]) is int
                and type(entry["gid"]) is int
                and 0 <= entry["uid"] < 2 ** 32
                and 0 <= entry["gid"] < 2 ** 32,
                "ADAPTER_CLOSURE_INVALID",
                "closure entry ownership is invalid",
            )
            paths.append(relative)
            if entry["kind"] == "FILE":
                root_bytes += entry["size"]
        _require(paths == sorted(set(paths)), "ADAPTER_CLOSURE_INVALID", "closure entries must be sorted and unique")
        _require(
            type(root["file_count"]) is int
            and type(root["directory_count"]) is int
            and type(root["total_bytes"]) is int
            and root["file_count"] >= 0
            and root["directory_count"] >= 0
            and 0 <= root["total_bytes"] <= MAX_CLOSURE_TOTAL_BYTES,
            "ADAPTER_CLOSURE_INVALID",
            "closure root counts must be bounded integers",
        )
        _require(
            root["file_count"] == file_count
            and root["directory_count"] == directory_count
            and root["total_bytes"] == root_bytes,
            "ADAPTER_CLOSURE_INVALID",
            "closure root counts do not match its entries",
        )
        expected_root_digest = hashlib.sha256(
            canonical_json_bytes({
                "mode": root["mode"],
                "uid": root["uid"],
                "gid": root["gid"],
                "entries": entries,
            })
        ).hexdigest()
        _require(
            isinstance(root["digest"], str)
            and hmac.compare_digest(root["digest"], expected_root_digest),
            "ADAPTER_CLOSURE_INVALID",
            "closure root digest does not match its entries",
        )
        total_entries += len(entries)
        total_bytes += root_bytes
    _require(root_paths == sorted(set(root_paths)), "ADAPTER_CLOSURE_INVALID", "closure roots must be sorted and unique")
    for index, left in enumerate(root_paths):
        for right in root_paths[index + 1:]:
            _require(
                Path(right).is_relative_to(Path(left)) is False,
                "ADAPTER_CLOSURE_INVALID",
                "adapter closure roots must not overlap",
            )
    for file_path in file_paths:
        _require(
            all(not Path(file_path).is_relative_to(Path(root)) for root in root_paths),
            "ADAPTER_CLOSURE_INVALID",
            "individual closure files must not overlap directory roots",
        )
    _require(
        total_entries <= MAX_CLOSURE_ENTRIES and total_bytes <= MAX_CLOSURE_TOTAL_BYTES,
        "ADAPTER_CLOSURE_TOO_LARGE",
        "adapter closure exceeds its aggregate bounds",
    )
    expected_digest = hashlib.sha256(
        canonical_json_bytes({"roots": roots, "files": files})
    ).hexdigest()
    _require(
        isinstance(closure["digest"], str) and hmac.compare_digest(closure["digest"], expected_digest),
        "ADAPTER_CLOSURE_INVALID",
        "adapter closure digest does not match its roots",
    )
    return closure


def verify_adapter_dependency_closure(value: Any) -> dict[str, Any]:
    closure = validate_adapter_dependency_closure(value)
    rebuilt = build_adapter_dependency_closure(
        [Path(root["path"]) for root in closure["roots"]]
        + [Path(item["path"]) for item in closure["files"]]
    )
    _require(
        hmac.compare_digest(rebuilt["digest"], closure["digest"])
        and canonical_json_bytes(rebuilt) == canonical_json_bytes(closure),
        "ADAPTER_CLOSURE_CHANGED",
        "adapter dependency closure differs from its preregistered bytes",
    )
    return closure


def closure_contains_executable(value: Any, executable: Path, sha256: str) -> bool:
    closure = validate_adapter_dependency_closure(value)
    executable_text = str(executable)
    if (
        not executable.is_absolute()
        or os.path.normpath(executable_text) != executable_text
        or any(part in {".", ".."} for part in executable.parts)
    ):
        return False
    for item in closure["files"]:
        if item["path"] == executable_text:
            return hmac.compare_digest(item["sha256"], sha256)
    for root in closure["roots"]:
        root_path = Path(root["path"])
        try:
            relative = executable.relative_to(root_path).as_posix()
        except ValueError:
            continue
        for entry in root["entries"]:
            if entry["kind"] == "FILE" and entry["path"] == relative:
                return hmac.compare_digest(entry["sha256"], sha256)
    return False

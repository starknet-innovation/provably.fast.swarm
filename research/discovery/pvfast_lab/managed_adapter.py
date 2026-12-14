"""Managed adapter preparation: WorkJournal meets the supervised coordinator.

Operator-owned preparation facts for connecting Codex's ``WorkJournal`` to the
existing coordinator/supervisor machinery. This module never dispatches,
never runs agents, never signals PIDs, and never refunds budgets. It
produces the go/no-go facts a dispatcher must consult.

Repairs in this revision (internal issue #106 integration review, 2026-09-05):

1. **Cleanup verification binds actual retained execution evidence.** The
   verifier now resolves supervisor evidence from a coordinator-receipt
   adapter run that itself carries ``run_id``, ``work_id``, ``attempt_id``
   and ``patch_digest`` identities, and jointly binds them to the journal's
   RUNNING event. A receipt whose adapter run lacks these identities is a
   typed contract conflict: the missing binding is reported, never
   manufactured. Wrong-run, wrong-attempt, wrong-patch and fabricated
   receipts all fail.
2. **Host-slot occupancy survives a coordinator crash.** The slot record is
   a durable file, not just the OS advisory lock. Acquisition never
   truncates an unresolved record: a record with cleanup unverified is a
   blocked slot until reconciliation through verified evidence. Release
   consumes a reconciliation verdict bound to the reservation, not an
   arbitrary digest string.
3. **Current occupancy uses validated journal replay.** ``WorkJournal.status``
   (the core's own ``_replay``) is authoritative for the run's live state;
   historical events no longer block completed work, and raw-line parsing
   outside validation is gone.
4. A stable lock inode is opened without following symlinks, with ownership,
   type and permission checks. Slot state is a separate, atomically replaced
   record, so a crash can expose either the old complete state or the new
   complete state, never a valid prefix plus stale suffix.

Mergeability revision (internal issue #106 follow-up, 2026-09-05):

5. **Stable lock plus atomic state.** Mutual exclusion lives on a hidden,
   stable guard inode. The durable state at ``self.path`` is read through the
   anchored directory and replaced with write/fsync/rename/fsync-directory.
   Reads are bounded; every mutation proves both the guard and current state
   names still resolve to the expected inodes. Every record carries the
   guard dev/inode, so a foreign record fails closed.
6. **An anchored parent directory.** The private parent is opened once as a
   directory descriptor without following symlinks; the slot file is opened
   through it (``openat`` semantics where the platform provides them, else
   an inode-proving fail-closed fallback), so renaming or symlinking the
   parent cannot redirect a later open.
7. **Native receipt identity (v4).** The coordinator receipt schema now
   carries ``run_id``/``work_id`` natively on every adapter run alongside
   ``attempt_id``/``patch_digest``; the cleanup verifier binds the four from
   the retained evidence only and synthesizes nothing. v3 receipts are
   refused as unsupported.
"""
from __future__ import annotations

import ctypes
import errno
import fcntl
import hashlib
import json
import os
import stat
from pathlib import Path
from typing import Any, Callable

from .research_context import ResearchError, canonical_json_bytes, decode, read_retained
from .research_work import WorkJournal

RECEIPT_SCHEMA = "provably-fast.coordinator-receipt.v4"
SLOT_RECORD_SCHEMA = "provably.fast/host-slot-record/v2"
SLOT_RECORD_MAX_BYTES = 4096
COORDINATOR_RECEIPT_MAX_BYTES = 8_000_000
COORDINATOR_RECEIPT_KEYS = frozenset({
    "schema_version", "truth_label", "campaign_id", "campaign_digest",
    "plan_digest", "supervisor_profile_digest", "research_mode",
    "coordinator_identity", "role_outcomes", "adapter_runs",
    "blindness_boundary", "strong_filesystem_blindness",
    "reproduction_failure", "decision",
})
# openat/fstatat anchoring: available on macOS and Linux; the fallback path
# proves the opened inode against the anchored name instead.
OPENAT_SUPPORTED = os.open in os.supports_dir_fd
SUPERVISOR_EVIDENCE_KEYS = frozenset({
    "schema_version", "profile_id", "profile_digest", "kind", "truth_label",
    "network_policy", "teardown_policy", "environment_names", "supported",
    "cleanup_verified", "accounting_started", "tools", "workspace", "cgroup",
    "terminal", "diagnostic",
})
SUPERVISOR_POLICY_KEYS = frozenset({
    "profile_id", "kind", "truth_label", "network_policy",
    "teardown_policy", "environment_names",
})
# Adapter-run identity the cleanup verifier binds jointly. Receipt v4
# carries these as native AdapterRunEvidence fields; the verifier reads them
# from the retained run and never synthesizes any of the four.
NATIVE_IDENTITY_KEYS = ("run_id", "work_id", "attempt_id", "patch_digest")


class ManagedAdapterError(ValueError):
    def __init__(self, reason_code: str, detail: str) -> None:
        super().__init__(detail)
        self.reason_code = reason_code


def _is_sha256(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(
        character in "0123456789abcdef" for character in value
    )


def _read_all_bounded(descriptor: int, *, limit: int) -> bytes:
    """Bounded read-all from a descriptor; short reads never truncate.

    Reads in a loop until EOF so a torn or slow writer cannot be mistaken
    for the whole record, and refuses anything past the byte bound.
    """
    os.lseek(descriptor, 0, os.SEEK_SET)
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = os.read(descriptor, 4096)
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            raise ManagedAdapterError("SLOT_RECORD_INVALID", "slot record exceeds its byte bound")
        chunks.append(chunk)
    return b"".join(chunks)


def _write_all(descriptor: int, payload: bytes) -> None:
    view = memoryview(payload)
    while view:
        written = os.write(descriptor, view)
        if written == 0:
            raise ManagedAdapterError("HOST_SLOT_INVALID", "slot record write made no progress")
        view = view[written:]
    os.fsync(descriptor)


def _open_at(
    dir_descriptor: int, name: str, flags: int, mode: int | None = None
) -> int:
    """Open a name relative to an anchored directory on every POSIX host.

    Filesystem invariant: the caller owns an already-verified directory
    descriptor and supplies one basename, never a path. Every lookup and
    publication stays relative to that descriptor; caller flags include
    ``O_NOFOLLOW`` where substitution matters; and a non-exclusive persistent
    name becomes visible only after its inode has the requested private mode.
    An exclusive create names a caller-owned temporary artifact and is never a
    persistent final publication. The fallback must preserve those properties
    without reopening the parent by pathname.
    """
    if OPENAT_SUPPORTED:
        if mode is None:
            return os.open(name, flags, dir_fd=dir_descriptor)
        return os.open(name, flags, mode, dir_fd=dir_descriptor)

    libc = ctypes.CDLL(None, use_errno=True)
    openat = libc.openat
    # Variadic calls need their fixed arguments declared on macOS arm64.
    openat.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int]
    openat.restype = ctypes.c_int
    encoded = os.fsencode(name)
    create = mode is not None and bool(flags & os.O_CREAT)
    if not create:
        descriptor = openat(dir_descriptor, encoded, flags)
        if descriptor < 0:
            code = ctypes.get_errno()
            raise OSError(code, os.strerror(code), name)
        return descriptor

    if not flags & os.O_EXCL:
        descriptor = openat(
            dir_descriptor, encoded, flags & ~(os.O_CREAT | os.O_EXCL)
        )
        if descriptor >= 0:
            return descriptor
        if ctypes.get_errno() != errno.ENOENT:
            code = ctypes.get_errno()
            raise OSError(code, os.strerror(code), name)

    # Marshal the variadic mode_t explicitly after the fixed arguments above.
    # For an exclusive temporary name, mode 000 is crash-safe: an
    # interrupted create leaves only an unreachable staging inode. Publish a
    # persistent non-exclusive name only after fchmod, using atomic linkat.
    staged_name = (
        name if flags & os.O_EXCL
        else f".{name}.{os.getpid()}.{os.urandom(8).hex()}.create"
    )
    descriptor = openat(
        dir_descriptor,
        os.fsencode(staged_name),
        flags | os.O_EXCL,
        ctypes.c_uint(0),
    )
    if descriptor < 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code), staged_name)
    try:
        os.fchmod(descriptor, mode)
        if staged_name != name:
            try:
                _link_at(dir_descriptor, staged_name, name)
            except FileExistsError:
                os.close(descriptor)
                descriptor = -1
                _unlink_at(dir_descriptor, staged_name)
                return _open_at(
                    dir_descriptor, name, flags & ~os.O_CREAT, mode=None
                )
            _unlink_at(dir_descriptor, staged_name)
        return descriptor
    except BaseException:
        if descriptor >= 0:
            os.close(descriptor)
        if staged_name != name:
            try:
                _unlink_at(dir_descriptor, staged_name)
            except FileNotFoundError:
                pass
        raise


def _link_at(dir_descriptor: int, source: str, destination: str) -> None:
    if os.link in os.supports_dir_fd:
        os.link(
            source,
            destination,
            src_dir_fd=dir_descriptor,
            dst_dir_fd=dir_descriptor,
            follow_symlinks=False,
        )
        return
    libc = ctypes.CDLL(None, use_errno=True)
    linkat = libc.linkat
    linkat.argtypes = [
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_int,
    ]
    linkat.restype = ctypes.c_int
    if linkat(
        dir_descriptor,
        os.fsencode(source),
        dir_descriptor,
        os.fsencode(destination),
        0,
    ) != 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code), source, destination)


def _replace_at(dir_descriptor: int, source: str, destination: str) -> None:
    """Atomic same-directory replacement through an anchored directory fd."""
    if os.replace in os.supports_dir_fd:
        os.replace(
            source, destination,
            src_dir_fd=dir_descriptor, dst_dir_fd=dir_descriptor,
        )
        return
    libc = ctypes.CDLL(None, use_errno=True)
    renameat = libc.renameat
    renameat.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p]
    renameat.restype = ctypes.c_int
    if renameat(
        dir_descriptor, os.fsencode(source),
        dir_descriptor, os.fsencode(destination),
    ) != 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code), source, destination)


def _unlink_at(dir_descriptor: int, name: str) -> None:
    if os.unlink in os.supports_dir_fd:
        os.unlink(name, dir_fd=dir_descriptor)
        return
    libc = ctypes.CDLL(None, use_errno=True)
    unlinkat = libc.unlinkat
    unlinkat.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int]
    unlinkat.restype = ctypes.c_int
    if unlinkat(dir_descriptor, os.fsencode(name), 0) != 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code), name)


def _parse_slot_record(raw: bytes, path: Path) -> dict[str, Any]:
    try:
        value = json.loads(raw.decode("ascii"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ManagedAdapterError(
            "SLOT_RECORD_TORN", f"slot record at {path} is not valid JSON"
        ) from exc
    if not isinstance(value, dict) or set(value) != {
        "schema", "run_id", "work_id", "attempt_id", "patch_digest",
        "cleanup_digest", "state", "lock_dev", "lock_ino",
    } or value.get("schema") != SLOT_RECORD_SCHEMA:
        raise ManagedAdapterError("SLOT_RECORD_INVALID", "slot record has an unexpected shape")
    for key in ("run_id", "work_id"):
        if not isinstance(value[key], str) or not value[key]:
            raise ManagedAdapterError("SLOT_RECORD_INVALID", f"slot record {key} must be a non-empty string")
    for key in ("attempt_id", "patch_digest"):
        if not isinstance(value[key], str) or not value[key]:
            raise ManagedAdapterError("SLOT_RECORD_INVALID", f"slot record {key} must be a non-empty string")
    if value["state"] not in {"IDLE", "RUNNING"}:
        raise ManagedAdapterError("SLOT_RECORD_INVALID", "slot record state must be IDLE or RUNNING")
    if value["cleanup_digest"] is not None and not (
        isinstance(value["cleanup_digest"], str) and len(value["cleanup_digest"]) == 64
    ):
        raise ManagedAdapterError("SLOT_RECORD_INVALID", "slot record cleanup digest must be a sha256 or null")
    for key in ("lock_dev", "lock_ino"):
        if type(value[key]) is not int or value[key] < 0:
            raise ManagedAdapterError("SLOT_RECORD_INVALID", f"slot record {key} must be a non-negative integer")
    return value


class HostSlotGuard:
    """A durable, cross-run, single-host measurement slot.

    The OS ``flock`` provides advisory mutual exclusion between live
    processes; the durable record survives a holder's death and records
    whether the last holder's cleanup was ever verified. An unresolved
    RUNNING record is a **blocked** slot: acquisition refuses until an
    operator-supplied reconciliation verdict, bound to that exact record,
    clears it. Expiry alone never frees the slot.

    Anchor model (internal issue #106 hardening):

    * The private parent directory is anchored once per acquisition by an
      open directory descriptor, opened without following symlinks. Every
      path-level operation afterwards resolves through that anchor
      (``openat``/``fstatat`` semantics where the platform provides them),
      so renaming or symlinking the parent cannot redirect a later open.
    * The slot file is opened exactly once per acquisition; every read and
      write of the durable record goes through that single locked
      descriptor. ``self.path`` is never reopened after the flock.
    * Before every mutation the guard verifies that the name still resolves,
      through the anchored directory, to the locked inode, and every record
      carries the dev/inode it was written to; a substituted file or a
      foreign record fails closed as ``HOST_SLOT_SUBSTITUTED``.
    """

    def __init__(self, path: Path):
        self.path = path
        self._lock_name = f".{path.name}.guard"
        self._descriptor: int | None = None
        self._dir_descriptor: int | None = None
        self._record: dict[str, Any] | None = None
        self._state_identity: tuple[int, int] | None = None
        self._acquire_cleanup_digest: str | None = None

    # -- lifecycle ---------------------------------------------------------

    def acquire(self, *, reconciliation: "Reconciliation | None" = None) -> None:
        """Take the slot; refuse while an unresolved record blocks it.

        ``reconciliation`` may clear a stale RUNNING record only when its
        verdict is bound to that record's run/work identity and carries a
        verified cleanup digest from retained evidence.
        """
        if reconciliation is not None and not _is_verified_reconciliation(reconciliation):
            raise ManagedAdapterError(
                "RECONCILIATION_INVALID",
                "host slot reconciliation must be a verifier-minted capability",
            )
        if self._descriptor is not None:
            raise ManagedAdapterError("HOST_SLOT_HELD", "host slot already held by this process")
        parent = self.path.parent
        try:
            # Anchor the parent without following symlinks: a replaced or
            # symlinked parent fails here instead of redirecting the open.
            dir_descriptor = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        except OSError as exc:
            detail = (
                "host slot parent is a symbolic link"
                if exc.errno == errno.ELOOP
                else "host slot parent cannot be anchored as a private directory"
            )
            raise ManagedAdapterError("HOST_SLOT_INVALID", detail) from exc
        try:
            directory_metadata = os.fstat(dir_descriptor)
            if (not stat.S_ISDIR(directory_metadata.st_mode)
                    or directory_metadata.st_uid != os.geteuid()
                    or directory_metadata.st_mode & 0o077):
                raise ManagedAdapterError(
                    "HOST_SLOT_INVALID", "host slot parent must be private and operator-owned"
                )
            try:
                # The parent path is never re-resolved. Python's dir_fd form is
                # preferred; libc openat supplies the same anchored operation
                # on POSIX builds where Python does not expose it.
                descriptor = _open_at(
                    dir_descriptor,
                    self._lock_name,
                    os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW,
                    0o600,
                )
            except ManagedAdapterError:
                os.close(descriptor)
                raise
            except OSError as exc:
                detail = "host slot path is a symbolic link" if exc.errno == errno.ELOOP else "host slot path cannot be opened"
                raise ManagedAdapterError("HOST_SLOT_INVALID", detail) from exc
            try:
                file_metadata = os.fstat(descriptor)
                if not stat.S_ISREG(file_metadata.st_mode):
                    raise ManagedAdapterError("HOST_SLOT_INVALID", "host slot path is not a regular file")
                if file_metadata.st_uid != os.geteuid() or file_metadata.st_mode & 0o077:
                    raise ManagedAdapterError(
                        "HOST_SLOT_INVALID", "host slot file must be private and operator-owned"
                    )
                try:
                    fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except OSError as exc:
                    raise ManagedAdapterError(
                        "HOST_SLOT_BUSY", "another run holds the host measurement slot"
                    ) from exc
                # The record, not the lock, decides whether the slot is
                # reusable. Read it through the anchored parent while the
                # stable guard inode is locked.
                existing, state_identity = self._read_state(dir_descriptor)
                if existing is not None:
                    if (existing["lock_dev"], existing["lock_ino"]) != (
                        file_metadata.st_dev, file_metadata.st_ino
                    ):
                        raise ManagedAdapterError(
                            "HOST_SLOT_SUBSTITUTED",
                            "slot record was written for a different file than the locked one",
                        )
                if existing is not None and existing["state"] == "RUNNING":
                    resolved = False
                    if reconciliation is not None:
                        resolved = reconciliation.matches(existing)
                    if not resolved:
                        raise ManagedAdapterError(
                            "HOST_SLOT_BLOCKED",
                            "previous run died without verified cleanup; the slot stays blocked "
                            "until an operator reconciliation bound to this record clears it",
                        )
            except BaseException:
                try:
                    fcntl.flock(descriptor, fcntl.LOCK_UN)
                except OSError:
                    pass
                os.close(descriptor)
                raise
        except BaseException:
            os.close(dir_descriptor)
            raise
        self._descriptor = descriptor
        self._dir_descriptor = dir_descriptor
        self._record = existing
        self._state_identity = state_identity
        self._acquire_cleanup_digest = (
            reconciliation.cleanup_digest
            if existing is not None and existing["state"] == "RUNNING"
            else None
        )

    def record_running(
        self, *, run_id: str, work_id: str, attempt_id: str, patch_digest: str
    ) -> None:
        """Persist the unresolved RUNNING occupancy with its full identity.

        The durable record is jointly bound to the run, work, attempt and
        patch, the same four identities the retained cleanup evidence must
        carry, so a reconciliation for a different attempt or patch of the
        same work can never clear it.
        """
        self._require_held()
        self._verify_anchor()
        previous_record = self._record
        previous_identity = self._state_identity
        previous_cleanup_digest = self._acquire_cleanup_digest
        record = {
            "schema": SLOT_RECORD_SCHEMA,
            "run_id": run_id,
            "work_id": work_id,
            "attempt_id": attempt_id,
            "patch_digest": patch_digest,
            "cleanup_digest": None,
            "state": "RUNNING",
            **self._lock_identity(),
        }
        try:
            self._persist(record)
        except BaseException as transition_error:
            # No worker has been launched yet. Recover the old durable state
            # only when an anchored reread proves whether replacement
            # happened. Ambiguous or failed rollback remains blocked.
            try:
                durable, durable_identity = self._read_state(self._dir_descriptor)
                self._record = durable
                self._state_identity = durable_identity
                if durable == record:
                    if previous_record is None:
                        _unlink_at(self._dir_descriptor, self.path.name)
                        os.fsync(self._dir_descriptor)
                        self._record = None
                        self._state_identity = None
                    else:
                        self._persist(previous_record)
                        self._record = previous_record
                    self._acquire_cleanup_digest = previous_cleanup_digest
                elif durable == previous_record and durable_identity == previous_identity:
                    self._acquire_cleanup_digest = previous_cleanup_digest
                else:
                    self._acquire_cleanup_digest = None
            except BaseException as recovery_error:
                self._record = record
                self._acquire_cleanup_digest = None
                raise ManagedAdapterError(
                    "HOST_SLOT_TRANSITION_FAILED",
                    "running-state persistence failed and prior state could not be restored",
                ) from recovery_error
            raise transition_error
        self._record = record
        # A reconciliation consumed while acquiring this slot applies only to
        # the previous RUNNING record. It can never authorize a probe release
        # after a new dispatch has been recorded.
        self._acquire_cleanup_digest = None

    def release(self, *, verdict: "Reconciliation | None" = None, probe: bool = False) -> None:
        """Release only through verified reconciliation or an explicit probe.

        A preflight probe (no dispatch ever happened) may release explicitly;
        anything else requires a ``Reconciliation`` bound to this holder's
        record with a verified cleanup digest. An arbitrary digest string is
        never sufficient.
        """
        self._require_held()
        self._verify_anchor()
        self._verify_state_anchor()
        if probe:
            if (
                self._record is not None
                and self._record["state"] == "RUNNING"
                and self._acquire_cleanup_digest is None
            ):
                raise ManagedAdapterError(
                    "HOST_SLOT_BLOCKED", "a recorded RUNNING occupancy needs reconciliation, not a probe"
                )
            self._write_idle(cleanup_digest=self._acquire_cleanup_digest)
            self._unlock()
            return
        if not _is_verified_reconciliation(verdict):
            raise ManagedAdapterError(
                "HOST_SLOT_BLOCKED",
                "host slot stays held until a verified reconciliation releases it; expiry is not death",
            )
        if self._record is not None and not verdict.matches(self._record):
            raise ManagedAdapterError(
                "HOST_SLOT_BLOCKED", "reconciliation is not bound to this holder's record"
            )
        self._write_idle(cleanup_digest=verdict.cleanup_digest)
        self._unlock()

    # -- internals ----------------------------------------------------------

    def _require_held(self) -> None:
        if self._descriptor is None:
            raise ManagedAdapterError("HOST_SLOT_INVALID", "host slot not held")

    def _lock_identity(self) -> dict[str, int]:
        metadata = os.fstat(self._descriptor)
        return {"lock_dev": metadata.st_dev, "lock_ino": metadata.st_ino}

    def _verify_anchor(self) -> None:
        """The anchored name must still resolve to the locked inode.

        Called before every mutation: a file substituted at the path (or an
        anchor directory that no longer contains the locked file) fails
        closed instead of writing state onto the wrong object.
        """
        self._require_held()
        locked = os.fstat(self._descriptor)
        try:
            named_descriptor = _open_at(
                self._dir_descriptor, self._lock_name, os.O_RDONLY | os.O_NOFOLLOW
            )
            try:
                named = os.fstat(named_descriptor)
            finally:
                os.close(named_descriptor)
        except OSError as exc:
            raise ManagedAdapterError(
                "HOST_SLOT_SUBSTITUTED", "the locked slot file is no longer reachable at its name"
            ) from exc
        if (named.st_dev, named.st_ino) != (locked.st_dev, locked.st_ino):
            raise ManagedAdapterError(
                "HOST_SLOT_SUBSTITUTED", "the path no longer names the locked slot file"
            )

    def _read_state(
        self, dir_descriptor: int
    ) -> tuple[dict[str, Any] | None, tuple[int, int] | None]:
        try:
            descriptor = _open_at(
                dir_descriptor, self.path.name, os.O_RDONLY | os.O_NOFOLLOW
            )
        except FileNotFoundError:
            return None, None
        except OSError as exc:
            detail = (
                "host slot state is a symbolic link"
                if exc.errno == errno.ELOOP
                else "host slot state cannot be opened safely"
            )
            raise ManagedAdapterError(
                "HOST_SLOT_INVALID", detail
            ) from exc
        try:
            metadata = os.fstat(descriptor)
            if not stat.S_ISREG(metadata.st_mode):
                raise ManagedAdapterError(
                    "HOST_SLOT_INVALID", "host slot state must be a regular file"
                )
            if metadata.st_uid != os.geteuid() or metadata.st_mode & 0o077:
                raise ManagedAdapterError(
                    "HOST_SLOT_INVALID", "host slot state must be private and operator-owned"
                )
            if metadata.st_size > SLOT_RECORD_MAX_BYTES:
                raise ManagedAdapterError(
                    "SLOT_RECORD_INVALID", "slot record exceeds its byte bound"
                )
            raw = _read_all_bounded(descriptor, limit=SLOT_RECORD_MAX_BYTES)
            if not raw:
                raise ManagedAdapterError(
                    "SLOT_RECORD_TORN", "existing slot state is empty"
                )
            return _parse_slot_record(raw, self.path), (metadata.st_dev, metadata.st_ino)
        finally:
            os.close(descriptor)

    def _verify_state_anchor(self) -> None:
        try:
            named_descriptor = _open_at(
                self._dir_descriptor, self.path.name, os.O_RDONLY | os.O_NOFOLLOW
            )
            try:
                named = os.fstat(named_descriptor)
            finally:
                os.close(named_descriptor)
        except FileNotFoundError:
            if self._state_identity is None:
                return
            raise ManagedAdapterError(
                "HOST_SLOT_SUBSTITUTED", "the durable slot state disappeared"
            )
        except OSError as exc:
            raise ManagedAdapterError(
                "HOST_SLOT_SUBSTITUTED", "the durable slot state cannot be verified"
            ) from exc
        if self._state_identity is None or (named.st_dev, named.st_ino) != self._state_identity:
            raise ManagedAdapterError(
                "HOST_SLOT_SUBSTITUTED", "the durable slot state was substituted"
            )

    def _persist(self, record: dict[str, Any]) -> None:
        payload = canonical_json_bytes(record)
        if len(payload) > SLOT_RECORD_MAX_BYTES:
            raise ManagedAdapterError(
                "SLOT_RECORD_INVALID", "slot record exceeds its byte bound"
            )
        self._verify_anchor()
        self._verify_state_anchor()
        temporary = f".{self.path.name}.{os.getpid()}.{id(self):x}.tmp"
        descriptor: int | None = None
        try:
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
            descriptor = _open_at(self._dir_descriptor, temporary, flags, 0o600)
            _write_all(descriptor, payload)
            os.close(descriptor)
            descriptor = None
            _replace_at(self._dir_descriptor, temporary, self.path.name)
            os.fsync(self._dir_descriptor)
            state_descriptor = _open_at(
                self._dir_descriptor, self.path.name, os.O_RDONLY | os.O_NOFOLLOW
            )
            try:
                metadata = os.fstat(state_descriptor)
            finally:
                os.close(state_descriptor)
            self._state_identity = (metadata.st_dev, metadata.st_ino)
        finally:
            if descriptor is not None:
                os.close(descriptor)
            try:
                _unlink_at(self._dir_descriptor, temporary)
            except FileNotFoundError:
                pass

    def _write_idle(self, *, cleanup_digest: str | None = None) -> None:
        if self._record is None:
            # A no-dispatch probe has no execution identity to retain. Empty is
            # the canonical reusable slot state; writing empty identity fields
            # would create a record rejected by our own parser on the next run.
            return
        record = {
            "schema": SLOT_RECORD_SCHEMA,
            "run_id": self._record["run_id"] if self._record else "",
            "work_id": self._record["work_id"] if self._record else "",
            "attempt_id": self._record["attempt_id"] if self._record else "",
            "patch_digest": self._record["patch_digest"] if self._record else "",
            "cleanup_digest": cleanup_digest,
            "state": "IDLE",
            **self._lock_identity(),
        }
        self._record = record
        self._persist(record)

    def _unlock(self) -> None:
        fcntl.flock(self._descriptor, fcntl.LOCK_UN)
        os.close(self._descriptor)
        os.close(self._dir_descriptor)
        self._descriptor = None
        self._dir_descriptor = None
        self._state_identity = None
        self._acquire_cleanup_digest = None


_RECONCILIATION_AUTHORITY = object()


class Reconciliation:
    """A capability minted only after retained cleanup evidence verifies.

    ``cleanup_digest`` must come from retained supervisor evidence via the
    cleanup verifier, and the verdict carries the full joint identity
    (run, work, attempt and patch) it was verified against, so it cannot be
    replayed onto a different attempt or patch of the same work.
    Construction is operator-side; a participant never reaches it. Callers
    cannot turn a boolean or an arbitrary digest into this capability: they
    must use ``from_verified_evidence`` with the verifier returned by
    ``supervisor_cleanup_verifier``.
    """

    __slots__ = (
        "run_id", "work_id", "attempt_id", "patch_digest", "cleanup_digest",
        "_authority", "_sealed",
    )

    def __init__(
        self, *, run_id: str, work_id: str, attempt_id: str, patch_digest: str,
        cleanup_digest: str, _authority: object | None = None,
    ):
        if _authority is not _RECONCILIATION_AUTHORITY:
            raise ManagedAdapterError(
                "RECONCILIATION_INVALID",
                "reconciliation must be minted from retained cleanup evidence",
            )
        if not isinstance(cleanup_digest, str) or len(cleanup_digest) != 64:
            raise ManagedAdapterError(
                "RECONCILIATION_INVALID", "cleanup digest must be a 64-hex retained-evidence digest"
            )
        for key, value in (
            ("run_id", run_id), ("work_id", work_id),
            ("attempt_id", attempt_id), ("patch_digest", patch_digest),
        ):
            if not isinstance(value, str) or not value:
                raise ManagedAdapterError(
                    "RECONCILIATION_INVALID", f"reconciliation {key} must be a non-empty identity"
                )
        object.__setattr__(self, "run_id", run_id)
        object.__setattr__(self, "work_id", work_id)
        object.__setattr__(self, "attempt_id", attempt_id)
        object.__setattr__(self, "patch_digest", patch_digest)
        object.__setattr__(self, "cleanup_digest", cleanup_digest)
        object.__setattr__(self, "_authority", _authority)
        object.__setattr__(self, "_sealed", True)

    def __setattr__(self, name: str, value: Any) -> None:
        if getattr(self, "_sealed", False):
            raise AttributeError("verified reconciliation capabilities are immutable")
        object.__setattr__(self, name, value)

    @property
    def verified(self) -> bool:
        return _is_verified_reconciliation(self)

    @classmethod
    def from_verified_evidence(
        cls,
        verifier: Callable[[dict[str, Any]], str],
        start_event: dict[str, Any],
    ) -> "Reconciliation":
        """Verify retained evidence and mint the bound verdict atomically.

        Only the closure returned by ``supervisor_cleanup_verifier`` carries
        the module-private authority marker. The same start event is verified
        and copied here, so the four identities cannot drift between
        verification and slot release.
        """
        if (
            getattr(verifier, "_pvfast_reconciliation_authority", None)
            is not _RECONCILIATION_AUTHORITY
        ):
            raise ManagedAdapterError(
                "RECONCILIATION_INVALID",
                "reconciliation requires the retained cleanup verifier",
            )
        cleanup_digest = verifier(start_event)
        detail = start_event.get("detail", {})
        return cls(
            run_id=start_event.get("run_id"),
            work_id=start_event.get("work_id"),
            attempt_id=detail.get("attempt_id"),
            patch_digest=detail.get("patch_digest"),
            cleanup_digest=cleanup_digest,
            _authority=_RECONCILIATION_AUTHORITY,
        )

    def matches(self, record: dict[str, Any]) -> bool:
        return (
            record.get("run_id") == self.run_id
            and record.get("work_id") == self.work_id
            and record.get("attempt_id") == self.attempt_id
            and record.get("patch_digest") == self.patch_digest
        )


def _is_verified_reconciliation(value: Any) -> bool:
    return (
        type(value) is Reconciliation
        and value._authority is _RECONCILIATION_AUTHORITY
        and value._sealed is True
    )


def supervisor_cleanup_verifier(
    receipt_path: Path,
    *,
    expected_receipt_digest: str,
    run_id: str,
    work_id: str,
    attempt_id: str,
    patch_digest: str,
    expected_profile_digest: str,
    expected_tools: dict[str, str],
    expected_policy: dict[str, Any],
) -> Callable[[dict[str, Any]], str]:
    """Verify cleanup only when a future dispatcher supplies one exact match.

    The current three-role coordinator allocates its evaluator attempt IDs
    internally and is not wired to ``WorkJournal.start``. This verifier does
    not bridge that phase gap: mismatched preallocated and retained attempt
    identities fail closed until internal #106 provides the managed dispatcher.
    """
    if not isinstance(expected_receipt_digest, str) or not _is_sha256(expected_receipt_digest):
        raise ManagedAdapterError(
            "CLEANUP_EVIDENCE_INVALID", "verification requires a pinned coordinator receipt digest"
        )
    for key, value in (
        ("run_id", run_id), ("work_id", work_id),
        ("attempt_id", attempt_id), ("patch_digest", patch_digest),
    ):
        if not isinstance(value, str) or not value:
            raise ManagedAdapterError(
                "CLEANUP_EVIDENCE_INVALID", f"verification {key} must be a non-empty identity"
            )
    if not isinstance(expected_tools, dict) or not expected_tools:
        raise ManagedAdapterError(
            "CLEANUP_EVIDENCE_INVALID",
            "verification requires the pinned supervisor tool set",
        )
    if not isinstance(expected_policy, dict) or set(expected_policy) != SUPERVISOR_POLICY_KEYS:
        raise ManagedAdapterError(
            "CLEANUP_EVIDENCE_INVALID",
            "verification requires the closed supervisor policy identity",
        )
    if any(
        not isinstance(expected_policy[key], str) or not expected_policy[key]
        for key in SUPERVISOR_POLICY_KEYS - {"environment_names"}
    ):
        raise ManagedAdapterError(
            "CLEANUP_EVIDENCE_INVALID",
            "supervisor policy identity contains an invalid label",
        )
    environment_names = expected_policy["environment_names"]
    if (
        not isinstance(environment_names, list)
        or any(not isinstance(name, str) or not name for name in environment_names)
        or environment_names != sorted(set(environment_names))
    ):
        raise ManagedAdapterError(
            "CLEANUP_EVIDENCE_INVALID",
            "supervisor policy environment identity is invalid",
        )
    # The receipt's adapter runs are the actual retained execution evidence.
    # A run qualifies only when it jointly carries the run, work, attempt and
    # patch identities this verification is for, and its supervisor block is
    # the closed evidence object the coordinator validator expects, bound to
    # the pinned profile and tools with accounting and cleanup both verified.
    # Missing native identity is reported, never inferred from caller inputs.

    def verify(start_event: dict[str, Any]) -> str:
        if (start_event.get("run_id") != run_id or start_event.get("work_id") != work_id):
            raise ManagedAdapterError(
                "CLEANUP_EVIDENCE_MISMATCH",
                "start event is not the work under verification",
            )
        detail = start_event.get("detail", {})
        if detail.get("attempt_id") != attempt_id or detail.get("patch_digest") != patch_digest:
            raise ManagedAdapterError(
                "CLEANUP_EVIDENCE_MISMATCH",
                "start event attempt or patch identity does not match the verification request",
            )
        try:
            raw = read_retained(receipt_path)
        except (OSError, ResearchError) as exc:
            raise ManagedAdapterError(
                "CLEANUP_EVIDENCE_UNAVAILABLE", f"cannot read retained receipt: {exc}"
            ) from exc
        if len(raw) > COORDINATOR_RECEIPT_MAX_BYTES:
            raise ManagedAdapterError(
                "CLEANUP_EVIDENCE_INVALID", "retained coordinator receipt exceeds its byte bound"
            )
        digest = hashlib.sha256(raw).hexdigest()
        if digest != expected_receipt_digest:
            raise ManagedAdapterError(
                "CLEANUP_EVIDENCE_MISMATCH", "retained coordinator receipt differs from its operator pin"
            )
        try:
            receipt = decode(raw)
        except ResearchError as exc:
            raise ManagedAdapterError(
                "CLEANUP_EVIDENCE_INVALID", "retained receipt is not valid JSON"
            ) from exc
        if not isinstance(receipt, dict) or receipt.get("schema_version") != RECEIPT_SCHEMA:
            raise ManagedAdapterError(
                "CLEANUP_EVIDENCE_INVALID", "receipt is not a coordinator receipt v4"
            )
        if set(receipt) != COORDINATOR_RECEIPT_KEYS or canonical_json_bytes(receipt) != raw:
            raise ManagedAdapterError(
                "CLEANUP_EVIDENCE_INVALID", "retained coordinator receipt is not the canonical closed v4 object"
            )
        if (receipt.get("truth_label") != "RESEARCH_ONLY_NOT_PROMOTED"
                or receipt.get("blindness_boundary") != "PROMPT_CONTEXT_ONLY"
                or receipt.get("strong_filesystem_blindness") is not False
                or receipt.get("supervisor_profile_digest") != expected_profile_digest
                or receipt.get("decision") not in {"HANDOFF", "NO_FINALIST"}):
            raise ManagedAdapterError(
                "CLEANUP_EVIDENCE_INVALID", "retained coordinator receipt contradicts its research contract"
            )
        serialized_runs = receipt.get("adapter_runs")
        if not isinstance(serialized_runs, list) or not serialized_runs:
            raise ManagedAdapterError(
                "CLEANUP_EVIDENCE_INVALID", "receipt has no adapter runs"
            )
        malformed_identity = False
        bound = None
        matching_identities = 0
        for run in serialized_runs:
            if not isinstance(run, dict):
                continue
            if any(key not in run for key in NATIVE_IDENTITY_KEYS):
                malformed_identity = True
                continue
            # A role that produced no attempt (or no patch) records null
            # identity honestly; it simply cannot bind this verification.
            if any(run.get(key) is None for key in NATIVE_IDENTITY_KEYS):
                continue
            if (run.get("run_id") != run_id or run.get("work_id") != work_id
                    or run.get("attempt_id") != attempt_id
                    or run.get("patch_digest") != patch_digest):
                continue
            matching_identities += 1
            if matching_identities > 1:
                raise ManagedAdapterError(
                    "CLEANUP_EVIDENCE_INVALID", "duplicate matching adapter run identities"
                )
            evidence = run.get("supervisor")
            if not isinstance(evidence, dict) or set(evidence) != SUPERVISOR_EVIDENCE_KEYS:
                continue
            if evidence.get("profile_digest") != expected_profile_digest:
                continue
            if evidence.get("tools") != expected_tools:
                continue
            if any(evidence.get(key) != expected_policy[key] for key in SUPERVISOR_POLICY_KEYS):
                continue
            bound = run
        if bound is None:
            if malformed_identity:
                # The receipt claims v4 but its runs lack the native
                # identity fields: schema-level corruption, reported.
                raise ManagedAdapterError(
                    "CLEANUP_EVIDENCE_INVALID",
                    "adapter run is not a v4 evidence object with native "
                    "run/work/attempt/patch identity",
                )
            raise ManagedAdapterError(
                "CLEANUP_EVIDENCE_MISMATCH",
                "no adapter run jointly matches this run, work, attempt, patch, profile and tools",
            )
        evidence = bound["supervisor"]
        # Cleanup authorizes resource reuse, not a successful experiment. Only
        # terminal outcomes with independently complete accounting may qualify.
        status = bound.get("process_status")
        returncode = bound.get("returncode")
        cleanup_eligible = {
            "COMPLETED", "NONZERO_EXIT", "TIMED_OUT", "CPU_LIMIT",
            "MEMORY_LIMIT", "PID_LIMIT", "WORKSPACE_LIMIT", "STDOUT_LIMIT",
            "STDERR_LIMIT", "PROMPT_DELIVERY_FAILED",
        }
        if (type(status) is not str or status not in cleanup_eligible
                or type(returncode) is not int
                or (status == "COMPLETED" and returncode != 0)
                or (status == "NONZERO_EXIT" and returncode == 0)):
            raise ManagedAdapterError(
                "CLEANUP_EVIDENCE_INVALID",
                "cleanup reconciliation requires a consistent terminal process outcome",
            )
        for key in ("supported", "accounting_started", "cleanup_verified"):
            if type(evidence.get(key)) is not bool:
                raise ManagedAdapterError(
                    "CLEANUP_EVIDENCE_INVALID",
                    f"supervisor {key} must be boolean",
                )
        diagnostic = evidence.get("diagnostic")
        if diagnostic is not None and (
            not isinstance(diagnostic, str)
            or not diagnostic
            or len(diagnostic) > 500
        ):
            raise ManagedAdapterError(
                "CLEANUP_EVIDENCE_INVALID",
                "supervisor diagnostic is invalid",
            )
        if evidence.get("schema_version") != 1:
            raise ManagedAdapterError(
                "CLEANUP_EVIDENCE_INVALID",
                "supervisor evidence uses an unsupported schema",
            )
        if evidence.get("supported") is not True:
            raise ManagedAdapterError(
                "CLEANUP_UNCONFIRMED",
                "supervisor did not execute under a supported boundary",
            )
        if evidence.get("accounting_started") is not True:
            raise ManagedAdapterError(
                "CLEANUP_UNCONFIRMED", "supervisor accounting never started"
            )
        if evidence.get("cleanup_verified") is not True:
            raise ManagedAdapterError(
                "CLEANUP_UNCONFIRMED", "supervisor did not verify cleanup"
            )
        for key in ("workspace", "cgroup", "terminal"):
            if not isinstance(evidence.get(key), dict):
                raise ManagedAdapterError(
                    "CLEANUP_EVIDENCE_INVALID", f"supervisor {key} evidence is invalid"
                )
        if status == "COMPLETED" and evidence.get("diagnostic") is not None:
            raise ManagedAdapterError(
                "CLEANUP_EVIDENCE_INVALID",
                "completed supervisor evidence cannot carry a failure diagnostic",
            )
        return digest

    # This marker is an in-process API capability, not a security boundary
    # against arbitrary operator code. It prevents accidental construction
    # from a caller-supplied boolean or digest; the operator process remains
    # part of the trusted computing base.
    setattr(verify, "_pvfast_reconciliation_authority", _RECONCILIATION_AUTHORITY)
    return verify


def current_run_occupancy(journal: WorkJournal) -> dict[str, Any]:
    """Current slot state from the journal's own validated replay.

    Uses ``WorkJournal.status``, the core's ``_replay``, so historical
    RESERVED/RUNNING events for work that has since completed do not block
    forever, and malformed or foreign-run history fails inside validation
    rather than being silently treated as idle.
    """
    try:
        return journal.status()
    except ResearchError as exc:
        raise ManagedAdapterError(exc.reason_code, str(exc)) from exc


def prepare_managed_run(
    journal: WorkJournal,
    *,
    host_slot: HostSlotGuard,
    reconciliation: Reconciliation | None = None,
) -> dict[str, Any]:
    """Preflight the managed run: journal replay clean, slot acquired.

    Uses validated replay (``current_run_occupancy``) for the run's live
    state; acquires the durable host slot; releases it immediately as an
    explicit no-dispatch probe. This never dispatches and never modifies the
    journal.
    """
    occupancy = current_run_occupancy(journal)
    if occupancy.get("slot_blocked"):
        raise ManagedAdapterError(
            "RUN_SLOT_OCCUPIED", "journal still holds a reservation or run"
        )
    host_slot.acquire(reconciliation=reconciliation)
    try:
        return {
            "schema": "provably.fast/managed-run-preflight/v1",
            "truth_label": "PREPARATION_NOT_AUTHORIZATION",
            "run_id": journal.run_id,
            "recipe_digest": journal.expected_recipe_digest,
            "journal_path": str(journal.path),
            "host_slot": str(host_slot.path),
            "cleanup_verifier_installed": journal.cleanup_verifier is not None,
            "journal_status_schema": occupancy.get("schema"),
            "dispatch_permitted": False,
        }
    finally:
        host_slot.release(probe=True)

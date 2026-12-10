"""Diagnostic verification of internal #224 privacy-transaction proofs against the evaluator's statement.

The evaluator owns the prepared input, whose one-line header carries the expected bootloader
output preimage ending in the fresh 128-bit nonce words; the trusted reference proof from the
pristine prover; and the pristine `privacy_verify` executable. The recursive verifier checks a
proof against the hash of that preimage, so the statement is bound by the verifier itself.
This is not a public scoring API or a frozen campaign manifest.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from .proof_claim_check import (
    ProofClaimError,
    ProofInfrastructureError,
    _reject_constant,
    _staged_verifier,
    _unique_pairs,
)

PREPARED_SCHEMA = "pf224-privacy-prepared/1"
VERIFY_ACCEPTED = 0
VERIFY_REJECTED = 20
STARK_PRIME = 2**251 + 17 * 2**192 + 1
_FELT_HEX = re.compile(r"0x[0-9a-f]{1,64}")


def nonce_words(nonce: bytes) -> list[int]:
    """The four big-endian 32-bit words the echo task writes for a 128-bit nonce."""
    if not isinstance(nonce, bytes) or len(nonce) != 16:
        raise ProofInfrastructureError("expected public nonce must be 128 bits")
    return [int.from_bytes(nonce[index:index + 4], "big") for index in range(0, 16, 4)]


def _parse_prepared_header(line: bytes) -> tuple[str, list[str]]:
    try:
        header = json.loads(line, object_pairs_hook=_unique_pairs, parse_constant=_reject_constant)
    except (ProofClaimError, UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise ProofInfrastructureError("prepared header is not unambiguous JSON") from exc
    if not isinstance(header, dict) or header.get("schema") != PREPARED_SCHEMA:
        raise ProofInfrastructureError("unexpected prepared-input schema")
    mode = header.get("mode")
    if mode == "setup_only" and set(header) == {"schema", "mode"}:
        return mode, []
    if mode != "prove" or set(header) != {"schema", "mode", "output_preimage"}:
        raise ProofInfrastructureError("prepared header has an unexpected mode or keys")
    preimage = header["output_preimage"]
    if (
        not isinstance(preimage, list) or not preimage
        or any(not isinstance(v, str) or _FELT_HEX.fullmatch(v) is None or int(v, 16) >= STARK_PRIME
               for v in preimage)
    ):
        raise ProofInfrastructureError("prepared output preimage is not a list of canonical felts")
    return mode, preimage


def _read_prepared(
    path: Path, max_header_bytes: int, max_prepared_bytes: int,
) -> tuple[str, list[str], str]:
    """Read, parse, and hash one stable prepared-input file handle."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except OSError as exc:
        raise ProofInfrastructureError("prepared input is unavailable") from exc
    try:
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                or not 0 < before.st_size <= max_prepared_bytes):
            raise ProofInfrastructureError("prepared input is not a bounded regular file")
        digest = hashlib.sha256()
        header = bytearray()
        header_complete = False
        remaining = before.st_size
        while remaining:
            chunk = os.read(fd, min(1 << 20, remaining))
            if not chunk:
                raise ProofInfrastructureError("prepared input changed while being read")
            digest.update(chunk)
            remaining -= len(chunk)
            if not header_complete:
                newline = chunk.find(b"\n")
                header.extend(chunk if newline < 0 else chunk[:newline + 1])
                header_complete = newline >= 0
                if len(header) > max_header_bytes:
                    raise ProofInfrastructureError("prepared input has no bounded header line")
        after = os.fstat(fd)
        identity = (before.st_dev, before.st_ino, before.st_size, before.st_ctime_ns)
        if identity != (after.st_dev, after.st_ino, after.st_size, after.st_ctime_ns):
            raise ProofInfrastructureError("prepared input changed while being read")
        if not header_complete:
            raise ProofInfrastructureError("prepared input has no bounded header line")
        mode, preimage = _parse_prepared_header(bytes(header))
        return mode, preimage, digest.hexdigest()
    except OSError as exc:
        raise ProofInfrastructureError("prepared input could not be read") from exc
    finally:
        os.close(fd)


def read_prepared_header(path: Path, max_header_bytes: int = 1024**2) -> tuple[str, list[str]]:
    """Return the mode and public output from one stable prepared-input read."""
    mode, preimage, _digest = _read_prepared(path, max_header_bytes, 8 * 1024**3)
    return mode, preimage


def _read_bounded_bytes(path: Path, max_bytes: int) -> tuple[bytes, tuple[int, int, int, int]]:
    if path.is_symlink():
        raise ProofClaimError("proof path must not be a symlink")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or not 0 < before.st_size <= max_bytes:
            raise ProofClaimError("proof is not a bounded regular file")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            raw = stream.read(max_bytes + 1)
        after = os.fstat(fd)
        identity = (before.st_dev, before.st_ino, before.st_size, before.st_ctime_ns)
        if len(raw) != before.st_size or identity != (after.st_dev, after.st_ino, after.st_size, after.st_ctime_ns):
            raise ProofClaimError("proof changed while being read")
        return raw, identity
    finally:
        os.close(fd)


def _run_verifier(staged: Path, proof_fd: int, statement_fd: int, timeout_seconds: int) -> int:
    try:
        os.lseek(proof_fd, 0, os.SEEK_SET)
        os.lseek(statement_fd, 0, os.SEEK_SET)
        return subprocess.run(
            [str(staged), f"/dev/fd/{proof_fd}", f"/dev/fd/{statement_fd}"],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            timeout=timeout_seconds, check=False, pass_fds=(proof_fd, statement_fd),
        ).returncode
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ProofInfrastructureError("pristine verifier was unavailable") from exc


def statement_sha256(preimage: list[str]) -> str:
    """Digest of an output preimage with its four nonce words zeroed.

    For one pinned transaction PIE and echo program, the rest (task count and sizes, program
    hashes, and the transaction's public outputs) is the same for every nonce, so this digest
    names the statement itself. Pinning a statement by this digest relies on SHA-256 second-
    preimage resistance: another preimage with the same digest would pass as the pinned one.
    It binds the public statement only; the prepared witness bytes are bound per pair by their
    recorded digest and by the retained-artifact digests of the job evidence.
    """
    if not isinstance(preimage, list) or len(preimage) < 4:
        raise ProofInfrastructureError("prepared output preimage is too short")
    masked = [*preimage[:-4], "0x0", "0x0", "0x0", "0x0"]
    return hashlib.sha256(json.dumps(masked, separators=(",", ":")).encode("ascii")).hexdigest()


def verify_privacy_claim(
    candidate_path: Path,
    reference_path: Path,
    prepared_path: Path,
    verifier: Path,
    *,
    expected_nonce: bytes,
    expected_verifier_sha256: str,
    expected_verifier_owner_uid: int,
    max_proof_bytes: int = 8 * 1024**2,
    max_prepared_bytes: int = 8 * 1024**3,
    timeout_seconds: int = 300,
    expected_statement_sha256: str | None = None,
) -> dict[str, Any]:
    """Accept only a candidate proof the pinned verifier accepts for the evaluator's statement.

    Invariant: the statement (output preimage) comes from the evaluator-prepared input, not the
    candidate; it must end with the fresh nonce words; the trusted reference and the candidate
    must both verify against it with the same immutable pristine executable. Verifier exit 20
    blames the candidate proof; any other failure is infrastructure. With
    `expected_statement_sha256`, the statement must also be the pinned one, so a retained pair
    for another transaction cannot stand in for it.
    """
    if (not 1 <= max_proof_bytes <= 128 * 1024**2
            or not 1 <= max_prepared_bytes <= 8 * 1024**3
            or not 1 <= timeout_seconds <= 3600):
        raise ProofInfrastructureError("invalid verification budget")
    words = nonce_words(expected_nonce)
    if (
        not isinstance(expected_verifier_sha256, str)
        or re.fullmatch(r"[0-9a-f]{64}", expected_verifier_sha256) is None
        or isinstance(expected_verifier_owner_uid, bool) or not isinstance(expected_verifier_owner_uid, int)
        or expected_verifier_owner_uid < 0
    ):
        raise ProofInfrastructureError("pinned verifier identity is invalid")
    mode, preimage, prepared_sha256 = _read_prepared(
        prepared_path, 1024**2, max_prepared_bytes,
    )
    if mode != "prove" or len(preimage) < 4 or [int(v, 16) for v in preimage[-4:]] != words:
        raise ProofInfrastructureError("prepared statement did not bind the expected public nonce")
    if expected_statement_sha256 is not None and statement_sha256(preimage) != expected_statement_sha256:
        raise ProofInfrastructureError("prepared statement is not the pinned privacy statement")
    try:
        candidate, candidate_identity = _read_bounded_bytes(candidate_path, max_proof_bytes)
    except OSError as exc:
        raise ProofClaimError("candidate proof is unavailable") from exc
    try:
        reference, reference_identity = _read_bounded_bytes(reference_path, max_proof_bytes)
    except (OSError, ProofClaimError) as exc:
        raise ProofInfrastructureError("trusted reference proof is unavailable") from exc
    if candidate_identity[:2] == reference_identity[:2]:
        raise ProofInfrastructureError("candidate and reference must be independent files")
    statement = json.dumps(preimage).encode("ascii")
    with (tempfile.TemporaryFile() as staged_reference,
          tempfile.TemporaryFile() as staged_candidate,
          tempfile.TemporaryFile() as staged_statement):
        for stream, raw in ((staged_reference, reference), (staged_candidate, candidate),
                            (staged_statement, statement)):
            stream.write(raw)
            stream.flush()
            os.fchmod(stream.fileno(), 0o400)
        with _staged_verifier(verifier, expected_verifier_sha256, expected_verifier_owner_uid) as staged:
            reference_code = _run_verifier(
                staged, staged_reference.fileno(), staged_statement.fileno(), timeout_seconds,
            )
            if reference_code != VERIFY_ACCEPTED:
                raise ProofInfrastructureError(
                    f"pristine verifier did not accept the trusted reference (exit {reference_code})"
                )
            candidate_code = _run_verifier(
                staged, staged_candidate.fileno(), staged_statement.fileno(), timeout_seconds,
            )
            if candidate_code == VERIFY_REJECTED:
                raise ProofClaimError("PROOF_REJECTED")
            if candidate_code != VERIFY_ACCEPTED:
                raise ProofInfrastructureError(
                    f"pristine verifier could not establish candidate validity (exit {candidate_code})"
                )
        if (os.pread(staged_reference.fileno(), len(reference) + 1, 0) != reference
                or os.pread(staged_candidate.fileno(), len(candidate) + 1, 0) != candidate
                or os.pread(staged_statement.fileno(), len(statement) + 1, 0) != statement):
            raise ProofInfrastructureError("staged proof changed during verification")
    try:
        candidate_after = _read_bounded_bytes(candidate_path, max_proof_bytes)
        reference_after = _read_bounded_bytes(reference_path, max_proof_bytes)
    except (OSError, ProofClaimError) as exc:
        raise ProofInfrastructureError("proof changed during verification") from exc
    if candidate_after != (candidate, candidate_identity) or reference_after != (reference, reference_identity):
        raise ProofInfrastructureError("proof changed during verification")
    return {
        "truth_label": "DIAGNOSTIC_PRIVACY_STATEMENT_MATCH_NOT_A_SCORE",
        "candidate_sha256": hashlib.sha256(candidate).hexdigest(),
        "candidate_bytes": len(candidate),
        "reference_sha256": hashlib.sha256(reference).hexdigest(),
        "reference_bytes": len(reference),
        "candidate_bytes_equal_reference": candidate == reference,
        "statement_sha256": hashlib.sha256(statement).hexdigest(),
        "prepared_sha256": prepared_sha256,
    }

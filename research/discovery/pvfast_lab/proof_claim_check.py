"""Diagnostic verification of proof bytes against a pristine reference claim.

The caller owns the trusted verifier executable and reference proof. This is
not a public scoring API or a replacement for a frozen campaign manifest.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import subprocess
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator


class ProofClaimError(RuntimeError):
    """A proof is invalid, ambiguous, or for the wrong public claim."""


class ProofInfrastructureError(RuntimeError):
    """The trusted verifier or reference path could not establish a result."""


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ProofClaimError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _reject_constant(_value: str) -> None:
    raise ProofClaimError("nonfinite JSON number")


def _read_proof(path: Path, max_bytes: int) -> tuple[dict[str, Any], str, int, tuple[int, int, int]]:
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
        if (
            len(raw) != before.st_size
            or (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
            != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
        ):
            raise ProofClaimError("proof changed while being read")
        try:
            proof = json.loads(
                raw, object_pairs_hook=_unique_pairs,
                parse_constant=_reject_constant,
            )
        except (UnicodeDecodeError, ValueError, RecursionError) as exc:
            raise ProofClaimError("proof is not unambiguous JSON") from exc
        if not isinstance(proof, dict):
            raise ProofClaimError("proof root is not an object")
        return proof, hashlib.sha256(raw).hexdigest(), len(raw), (
            before.st_dev, before.st_ino, before.st_ctime_ns
        )
    finally:
        os.close(fd)


def _verified_claim(proof: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    claim = proof.get("claim")
    stark_proof = proof.get("stark_proof")
    if not isinstance(claim, dict) or not isinstance(stark_proof, dict):
        raise ProofClaimError("proof has no claim or STARK proof")
    config = stark_proof.get("config")
    if not isinstance(config, dict):
        raise ProofClaimError("proof has no security configuration")
    return claim, config


def _nonce_in_public_output(claim: dict[str, Any], expected_nonce: bytes) -> bool:
    try:
        entries = claim["public_data"]["public_memory"]["output"]
    except (KeyError, TypeError):
        return False
    if not isinstance(entries, list) or len(entries) != 11:
        return False
    values: list[int] = []
    for entry in entries:
        if (
            not isinstance(entry, list) or len(entry) != 2
            or type(entry[0]) is not int
            or not isinstance(entry[1], list) or len(entry[1]) != 8
            or any(type(word) is not int or not 0 <= word < 2**32 for word in entry[1])
        ):
            return False
        values.append(sum(word << (32 * index) for index, word in enumerate(entry[1])))
    words = [int.from_bytes(expected_nonce[index:index + 4], "big") for index in range(0, 16, 4)]
    return values[-4:] == words


def _trusted_verifier_bytes(
    path: Path, expected_sha256: str, expected_owner_uid: int,
) -> tuple[bytes, tuple[int, int, int, int, int]]:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
        try:
            before = os.fstat(fd)
            if (
                not stat.S_ISREG(before.st_mode)
                or before.st_uid != expected_owner_uid
                or before.st_mode & 0o222
                or not 0 < before.st_size <= 256 * 1024**2
            ):
                raise ProofInfrastructureError("verifier is not bounded, owned, and read-only")
            with os.fdopen(fd, "rb", closefd=False) as stream:
                contents = stream.read(256 * 1024**2 + 1)
            after = os.fstat(fd)
            identity = (
                before.st_dev, before.st_ino, before.st_size,
                before.st_mtime_ns, before.st_ctime_ns,
            )
            if (
                len(contents) != before.st_size
                or identity != (
                    after.st_dev, after.st_ino, after.st_size,
                    after.st_mtime_ns, after.st_ctime_ns,
                )
                or hashlib.sha256(contents).hexdigest() != expected_sha256
            ):
                raise ProofInfrastructureError("verifier bytes or identity differ from pinned build")
            return contents, identity
        finally:
            os.close(fd)
    except OSError as exc:
        raise ProofInfrastructureError("trusted verifier is unavailable") from exc


@contextmanager
def _staged_verifier(
    original: Path, expected_sha256: str, expected_owner_uid: int,
) -> Iterator[Path]:
    contents, identity = _trusted_verifier_bytes(
        original, expected_sha256, expected_owner_uid,
    )
    try:
        with tempfile.TemporaryDirectory(prefix="pvfast-pristine-verifier-") as directory:
            staged = Path(directory) / "verify"
            with staged.open("xb") as stream:
                stream.write(contents)
                stream.flush()
                os.fsync(stream.fileno())
                os.fchmod(stream.fileno(), 0o500)
            try:
                yield staged
            finally:
                _, after = _trusted_verifier_bytes(
                    original, expected_sha256, expected_owner_uid,
                )
                if after != identity:
                    raise ProofInfrastructureError("trusted verifier changed during verification")
                _trusted_verifier_bytes(staged, expected_sha256, os.geteuid())
    except OSError as exc:
        raise ProofInfrastructureError("cannot stage pristine verifier") from exc


def verify_full_claim(
    candidate_path: Path,
    reference_path: Path,
    verifier: Path,
    *,
    expected_nonce: bytes,
    expected_verifier_sha256: str,
    expected_verifier_owner_uid: int,
    max_proof_bytes: int = 128 * 1024**2,
    timeout_seconds: int = 120,
) -> dict[str, Any]:
    """Accept only a pinned-verifier proof for the evaluator's full claim and nonce.

    Invariant: both proofs verify with the same immutable pristine executable;
    the candidate's complete public claim and security config equal the
    evaluator-owned reference, whose public output binds the fresh nonce.
    """
    if not 1 <= max_proof_bytes <= 128 * 1024**2 or not 1 <= timeout_seconds <= 3600:
        raise ProofInfrastructureError("invalid verification budget")
    if not isinstance(expected_nonce, bytes) or len(expected_nonce) != 16:
        raise ProofInfrastructureError("expected public nonce must be 128 bits")
    if (
        not isinstance(expected_verifier_sha256, str)
        or re.fullmatch(r"[0-9a-f]{64}", expected_verifier_sha256) is None
        or type(expected_verifier_owner_uid) is not int
        or expected_verifier_owner_uid < 0
    ):
        raise ProofInfrastructureError("pinned verifier identity is invalid")
    try:
        candidate, candidate_sha, candidate_bytes, candidate_inode = _read_proof(
            candidate_path, max_proof_bytes
        )
    except OSError as exc:
        raise ProofClaimError("candidate proof is unavailable") from exc
    try:
        reference, reference_sha, reference_bytes, reference_inode = _read_proof(
            reference_path, max_proof_bytes
        )
    except (OSError, ProofClaimError) as exc:
        raise ProofInfrastructureError("trusted reference proof is unavailable") from exc
    if candidate_inode == reference_inode:
        raise ProofInfrastructureError("candidate and reference must be independent files")
    try:
        reference_claim = _verified_claim(reference)
    except ProofClaimError as exc:
        raise ProofInfrastructureError("trusted reference claim is malformed") from exc
    candidate_claim = _verified_claim(candidate)
    if not _nonce_in_public_output(reference_claim[0], expected_nonce):
        raise ProofInfrastructureError("trusted reference did not bind expected public nonce")
    if candidate_claim != reference_claim:
        raise ProofClaimError("PUBLIC_CLAIM_MISMATCH")
    if not _nonce_in_public_output(candidate_claim[0], expected_nonce):
        raise ProofClaimError("PUBLIC_NONCE_MISMATCH")
    with _staged_verifier(verifier, expected_verifier_sha256, expected_verifier_owner_uid) as staged:
        for path, trusted in ((reference_path, True), (candidate_path, False)):
            try:
                result = subprocess.run(
                    [str(staged), "--proof_path", str(path), "--channel_hash", "blake2s"],
                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL, timeout=timeout_seconds, check=False,
                )
            except (OSError, subprocess.TimeoutExpired) as exc:
                raise ProofInfrastructureError("pristine verifier was unavailable") from exc
            if result.returncode != 0:
                if trusted:
                    raise ProofInfrastructureError("pristine verifier rejected trusted reference")
                # The pinned CLI uses exit 1 for both invalid proofs and I/O
                # errors, so a nonzero exit cannot truthfully blame the proof.
                raise ProofInfrastructureError(
                    f"pristine verifier could not establish candidate validity (exit {result.returncode})"
                )
    try:
        candidate_after = _read_proof(candidate_path, max_proof_bytes)
        reference_after = _read_proof(reference_path, max_proof_bytes)
    except (OSError, ProofClaimError) as exc:
        raise ProofInfrastructureError("proof changed during verification") from exc
    if (
        (candidate_after[1], candidate_after[3]) != (candidate_sha, candidate_inode)
        or (reference_after[1], reference_after[3]) != (reference_sha, reference_inode)
    ):
        raise ProofInfrastructureError("proof changed during verification")
    return {
        "truth_label": "DIAGNOSTIC_FULL_CLAIM_MATCH_NOT_A_SCORE",
        "candidate_sha256": candidate_sha,
        "candidate_bytes": candidate_bytes,
        "reference_sha256": reference_sha,
        "reference_bytes": reference_bytes,
    }



GUARD_NONCE_WORDS = 4
# The memory ids of the four nonce words in the pinned guard claim (`GUARD_CLAIM_SHA256`). The
# prover's memory gives each distinct value one id, so a nonce word whose value is already in
# memory (a Fibonacci counter up to 1,000,000, a frame pointer) takes that value's older id, and
# the nonce words after it move down one. 1,801,332 distinct values below 2^32 come before the
# nonce words, so about one guard pair in 600 named another statement. eval-02 reproduced it on
# 2026-12-01 with nonce words 1,000 and 999,999, and it fits the two rotation controls refused
# as "not the pinned guard statement" (2026-10-15 and 2026-12-01).
GUARD_NONCE_IDS = (1_802_464, 1_802_465, 1_802_466, 1_802_467)
# Candidate-attributable claim failures: the proof bytes came from the candidate worker.
_CANDIDATE_CLAIM_FAILURES = (
    "PUBLIC_CLAIM_MISMATCH", "PUBLIC_NONCE_MISMATCH", "proof is not unambiguous JSON",
    "proof root is not an object", "proof has no claim or STARK proof",
    "proof has no security configuration", "duplicate JSON key", "nonfinite JSON number",
)


def guard_claim_sha256(claim: dict[str, Any]) -> str:
    """Digest of a internal #292 guard claim with its four nonce entries in their pinned form.

    Each nonce entry gets a zero value and its id in the pinned claim (`GUARD_NONCE_IDS`), so
    neither the nonce nor the ids it moves count. Everything else in the claim (bootloader
    program, task program hashes, the Fibonacci output, component sizes, and boundary states)
    is the same for every nonce, so this digest names the guard statement itself. A nonce that
    repeats no value in memory already has those ids, so its digest is unchanged.
    """
    try:
        masked = json.loads(json.dumps(claim))
        output = masked["public_data"]["public_memory"]["output"]
        if not isinstance(output, list) or len(output) < GUARD_NONCE_WORDS:
            raise TypeError("public output is too short")
        for entry, pinned_id in zip(output[-GUARD_NONCE_WORDS:], GUARD_NONCE_IDS):
            if not isinstance(entry, list) or len(entry) != 2:
                raise TypeError("public output entry is not an id and a value")
            entry[0] = pinned_id
            entry[1] = [0] * 8
    except (KeyError, TypeError, IndexError, ValueError) as exc:
        raise ProofClaimError("guard claim has no public output") from exc
    raw = json.dumps(masked, sort_keys=True, separators=(",", ":")).encode("ascii")
    return hashlib.sha256(raw).hexdigest()


def security_config_sha256(config: dict[str, Any]) -> str:
    """Canonical digest of the verifier security configuration embedded in a proof."""
    try:
        raw = json.dumps(
            config, sort_keys=True, separators=(",", ":"), allow_nan=False,
        ).encode("ascii")
    except (TypeError, UnicodeEncodeError, ValueError) as exc:
        raise ProofClaimError("proof has an invalid security configuration") from exc
    return hashlib.sha256(raw).hexdigest()


def verify_guard_claim(
    candidate_path: Path,
    reference_path: Path,
    verifier: Path,
    *,
    expected_nonce: bytes,
    expected_claim_sha256: str,
    expected_security_config_sha256: str,
    expected_verifier_sha256: str,
    expected_verifier_owner_uid: int,
    max_proof_bytes: int,
) -> dict[str, Any]:
    """``verify_full_claim`` for the internal #292 guard, bound to the pinned guard statement.

    The pristine reference claim, with its nonce entries in their pinned form, must hash to
    the pinned statement digest, so a valid proof of any other program cannot stand in for
    the guard. Candidate claim failures (wrong claim, missing nonce, malformed proof) become
    ``PROOF_REJECTED``, the one code the paired runner and its replay accept for a stale
    proof; the specific mismatch stays on the exception chain. Anything else, including an
    unreadable candidate file, is an infrastructure failure.
    """
    if (not isinstance(expected_claim_sha256, str)
            or re.fullmatch(r"[0-9a-f]{64}", expected_claim_sha256) is None
            or not isinstance(expected_security_config_sha256, str)
            or re.fullmatch(r"[0-9a-f]{64}", expected_security_config_sha256) is None):
        raise ProofInfrastructureError("pinned guard statement or security digest is invalid")
    try:
        reference, reference_sha, _size, _inode = _read_proof(reference_path, max_proof_bytes)
        claim, config = _verified_claim(reference)
        statement = guard_claim_sha256(claim)
        security_config = security_config_sha256(config)
    except (OSError, ProofClaimError) as exc:
        raise ProofInfrastructureError("trusted guard reference is unavailable") from exc
    if statement != expected_claim_sha256:
        raise ProofInfrastructureError("trusted guard reference is not the pinned guard statement")
    if security_config != expected_security_config_sha256:
        raise ProofInfrastructureError(
            "trusted guard reference is not the pinned guard security configuration"
        )
    try:
        result = verify_full_claim(
            candidate_path, reference_path, verifier,
            expected_nonce=expected_nonce,
            expected_verifier_sha256=expected_verifier_sha256,
            expected_verifier_owner_uid=expected_verifier_owner_uid,
            max_proof_bytes=max_proof_bytes,
        )
    except ProofClaimError as exc:
        if str(exc).startswith(_CANDIDATE_CLAIM_FAILURES):
            raise ProofClaimError("PROOF_REJECTED") from exc
        raise ProofInfrastructureError(f"candidate guard proof could not be checked: {exc}") from exc
    if result["reference_sha256"] != reference_sha:
        raise ProofInfrastructureError("trusted guard reference changed during verification")
    return result

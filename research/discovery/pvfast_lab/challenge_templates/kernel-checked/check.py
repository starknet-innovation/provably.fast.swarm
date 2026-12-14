"""The kernel-checked verifier of @NAME@: Lean's kernel replays a proof of a statement this
challenge pins, against pinned versions of Lean and its libraries.

Usage: python3 check.py Submission.lean

It refuses `sorry`, a statement that differs from the pinned one, and any axiom beyond propext,
Quot.sound and Classical.choice. Its last line is the receipt, one JSON object with the file's
SHA-256, the toolchain, the target and the verdict. It exits 0 when the proof is accepted (verdict
ACCEPTED), 1 when it is refused (REJECTED, the submission's fault) and 2 when the checker itself
failed (CHECKER_FAILED, ours, never counted against the participant), including any exception
check() raises. For an example, see research/proven/lean/checker/check.py in the provably.fast
repository.

This is a stub. It checks nothing yet and answers every file with exit 2, so no result counts until
it is written and the controls in tests/ pass."""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path


def sha256_file(path: Path | str) -> str:
    """SHA-256 hex digest of a file, read in chunks so memory stays bounded."""
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def check(path: str) -> dict:
    """Replay the proof in `path` with Lean's kernel against the pinned statement and return the
    receipt, for example {"verdict": "ACCEPTED", "sha256": ..., "toolchain": ..., "target": ...}, or
    {"verdict": "REJECTED", "reason": "SORRY", ...}. A fault of the checker raises."""
    raise NotImplementedError("this checker is a stub: it checks nothing yet")


def failed(reason: str, exc: BaseException) -> int:
    """The checker's own failure: exit 2, never counted against the participant."""
    print(json.dumps({"verdict": "CHECKER_FAILED", "reason": reason,
                      "message": f"{type(exc).__name__}: {exc}"[:500]}, sort_keys=True, allow_nan=False))
    return 2


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: python3 check.py Submission.lean", file=sys.stderr)
        return 2
    try:
        receipt = check(argv[1])
        line = json.dumps(receipt, sort_keys=True, allow_nan=False)
    except NotImplementedError as exc:
        return failed("CHECKER_NOT_WRITTEN", exc)
    except Exception as exc:  # a fault in check(), whatever the file: ours
        return failed("CHECKER_RAISED", exc)
    if not isinstance(receipt, dict) or receipt.get("verdict") not in ("ACCEPTED", "REJECTED"):
        return failed("RECEIPT_INVALID", ValueError(f"check() returned {line[:200]}"))
    print(line)
    return 0 if receipt["verdict"] == "ACCEPTED" else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

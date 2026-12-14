"""The measured verifier of @NAME@: it applies a candidate patch to the pinned baseline, runs every
check, then measures one number (time, memory, gas) on inputs it holds back.

Usage: python3 score.py PATCH

Its last line is the receipt, one JSON object whose "verdict" is:

  ACCEPTED               every check passed; "score" is the number measured on the held-out inputs;
                         exit 0
  REJECTED               the candidate failed a check (the candidate's fault); "reason_code" says
                         which; exit 1
  INFRASTRUCTURE_FAILED  the evaluator itself failed (ours), including any exception score() raises:
                         retried, never counted against anyone; exit 2

with the hashes that bind the result: "patch_sha256", "scorer_sha256" and "hidden_set_sha256". For
an example, see research/falcon/evaluator/falcon_eval/score.py in the provably.fast repository. It
uses the same verdicts and reason_code, but names its score score_l2_gas, for its unit, and exits 0
on REJECTED too.

This is a stub. It scores nothing and reports INFRASTRUCTURE_FAILED for every patch, so no result
counts until it is written and the controls in tests/ pass."""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

EXIT = {"ACCEPTED": 0, "REJECTED": 1}


def sha256_file(path: Path | str) -> str:
    """SHA-256 hex digest of a file, read in chunks so memory stays bounded."""
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def score(patch: str) -> dict:
    """Apply the patch in file `patch`, run every check and measure. Return the receipt, for example
    {"verdict": "ACCEPTED", "reason_code": "SCORED", "score": 1234, "patch_sha256": ...} or
    {"verdict": "REJECTED", "reason_code": "CHECK_FAILED", ...}. A fault of the evaluator raises."""
    raise NotImplementedError("this evaluator is a stub: it scores nothing yet")


def failed(reason_code: str, exc: BaseException) -> int:
    """The evaluator's own failure: exit 2, retried, never counted against the participant."""
    print(json.dumps({"verdict": "INFRASTRUCTURE_FAILED", "reason_code": reason_code,
                      "message": f"{type(exc).__name__}: {exc}"[:500]}, sort_keys=True, allow_nan=False))
    return 2


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: python3 score.py PATCH", file=sys.stderr)
        return 2
    try:
        receipt = score(argv[1])
        line = json.dumps(receipt, sort_keys=True, allow_nan=False)
    except NotImplementedError as exc:
        return failed("SCORER_NOT_WRITTEN", exc)
    except Exception as exc:  # a fault in score(), whatever the patch: ours
        return failed("SCORER_RAISED", exc)
    if not isinstance(receipt, dict) or receipt.get("verdict") not in EXIT:
        return failed("RECEIPT_INVALID", ValueError(f"score() returned {line[:200]}"))
    print(line)
    return EXIT[receipt["verdict"]]


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

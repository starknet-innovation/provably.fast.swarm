"""The certified verifier of small-primes: it recomputes the claimed count from its definition.

Usage: python3 check.py INPUT.json

The input is {"primes": [...]}, a list of numbers. Each must be a whole number below LIMIT with no
divisor but 1 and itself, and none may repeat. The count is how many the list holds.

It prints one JSON object as its last line, then exits 0 when every number the input lists meets
the definition, 1 when one does not or the input is not JSON or is over MAX_BYTES (the input's
fault), and 2 when the check itself failed (ours, never counted against the participant). It is
the certified stub `pvfast challenge new` writes, with check() written."""
from __future__ import annotations

import json
import sys

MAX_BYTES = 64 * 1024  # a list of every number below LIMIT fits many times over
LIMIT = 100


def is_prime(number: int) -> bool:
    """By trial division, the definition itself: no divisor from 2 to the square root."""
    return number >= 2 and all(number % divisor for divisor in range(2, int(number ** 0.5) + 1))


def check(candidate: object) -> dict:
    """Recompute the count: every listed number is a prime below LIMIT, listed once."""
    if not isinstance(candidate, dict) or not isinstance(candidate.get("primes"), list):
        return {"valid": False, "reason": "NO_LIST", "message": 'the input must be {"primes": [...]}'}
    seen: set[int] = set()
    for index, number in enumerate(candidate["primes"]):
        if type(number) is not int or not 0 <= number < LIMIT:
            return {"valid": False, "reason": "OUT_OF_RANGE", "item": index}
        if number in seen:
            return {"valid": False, "reason": "LISTED_TWICE", "item": index}
        if not is_prime(number):
            return {"valid": False, "reason": "NOT_PRIME", "item": index}
        seen.add(number)
    return {"valid": True, "count": len(seen)}


def verdict(report: dict, code: int) -> int:
    print(json.dumps(report, sort_keys=True))
    return code


def failed(reason: str, exc: BaseException) -> int:
    """The check's own failure: exit 2, never counted against the participant."""
    return verdict({"valid": False, "status": "CHECKER_FAILED", "reason": reason,
                    "message": f"{type(exc).__name__}: {exc}"[:500]}, 2)


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: python3 check.py INPUT.json", file=sys.stderr)
        return 2
    try:
        with open(argv[1], "rb") as handle:
            data = handle.read(MAX_BYTES + 1)
    except (OSError, MemoryError) as exc:
        return failed("INPUT_UNREADABLE", exc)
    if len(data) > MAX_BYTES:
        return verdict({"valid": False, "reason": "INPUT_TOO_LARGE",
                        "message": f"the input is over {MAX_BYTES} bytes"}, 1)
    try:
        candidate = json.loads(data.decode("utf-8"))
    except ValueError as exc:  # not UTF-8, or not JSON: the input's fault
        return verdict({"valid": False, "reason": "INPUT_MALFORMED", "message": str(exc)[:500]}, 1)
    except (RecursionError, MemoryError) as exc:
        return failed("INPUT_UNPARSED", exc)
    try:
        report = check(candidate)
        line = json.dumps(report, sort_keys=True)
    except Exception as exc:  # a fault in check(), whatever the input: ours
        return failed("CHECK_RAISED", exc)
    if not isinstance(report, dict):
        return failed("REPORT_INVALID", TypeError(f"check() returned {type(report).__name__}, not a dict"))
    print(line)
    return 0 if report.get("valid") is True else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

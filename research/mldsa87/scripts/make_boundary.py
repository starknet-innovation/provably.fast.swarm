"""Write the evaluator's fixed boundary vectors (evaluator/tests/data/boundary.json): signatures
whose largest z coefficient sits exactly at the norm bound GAMMA1 - BETA (invalid, for their norm
alone) or one below it (valid), each sign, and valid signatures with the most hints the signer
gave. Rare enough that finding them takes thousands of signatures, so they are made once; the
evaluator also checks a fresh over-bound signature in every job.

    python3 research/mldsa87/scripts/make_boundary.py   (needs dilithium-py)
"""
from __future__ import annotations

import json
import random
import sys
from pathlib import Path

EVALUATOR = Path(__file__).resolve().parents[1] / "evaluator"
sys.path.insert(0, str(EVALUATOR))

from mldsa87_eval import mldsa87 as M  # noqa: E402
from mldsa87_eval.signer import MlDsaSigner, Signed  # noqa: E402

BOUND = M.GAMMA1 - M.BETA


def z_of(signed: Signed) -> list[int]:
    return M.z_coefficients(M.unpack_felts(signed.signature, M.SIG_BYTES))


def peak(value: int):
    """Accept a signature whose largest |z| is exactly |value|, reached with value's sign."""
    return lambda signed: signed.max_z == abs(value) and value in z_of(signed)


def main() -> int:
    signer, rng = MlDsaSigner(), random.Random()
    key = signer.keygen()
    out = []

    def add(name: str, signed: Signed, expect: bool) -> None:
        verdict = M.verify_felts(signed.message, signed.public_key, signed.signature)
        assert verdict.valid == expect, (name, verdict)
        out.append({"name": name, "expect": expect, "reason": verdict.reason, "message": hex(signed.message),
                    "public_key": [hex(v) for v in signed.public_key],
                    "signature": [hex(v) for v in signed.signature]})
        print(name, verdict.reason, signed.max_z, signed.hints, flush=True)

    for value in (BOUND, -BOUND):
        add(f"z_at_bound_{'pos' if value > 0 else 'neg'}", signer.sign(
            key, rng.randrange(M.FELT_PRIME), z_bound=M.GAMMA1, accept=peak(value), max_tries=100_000), False)
    for value in (BOUND - 1, -(BOUND - 1)):
        add(f"z_max_valid_{'pos' if value > 0 else 'neg'}", signer.sign(
            key, rng.randrange(M.FELT_PRIME), accept=peak(value), max_tries=100_000), True)
    most = max((signer.sign(key, rng.randrange(M.FELT_PRIME)) for _ in range(3000)), key=lambda s: s.hints)
    add(f"hints_{most.hints}", most, True)
    add("message_two_248", signer.sign(key, 1 << 248), True)
    path = EVALUATOR / "tests" / "data" / "boundary.json"
    path.write_text(json.dumps({"schema": "provably.fast/mldsa87-boundary/1", "cases": out}, indent=1) + "\n")
    print(f"wrote {len(out)} boundary vectors to {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

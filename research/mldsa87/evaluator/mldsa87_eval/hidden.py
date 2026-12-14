"""Make the season's held-out signatures: fixed, valid, two on each of eight fresh keys, on random
messages. A transaction's validation barely depends on the signature (SampleInBall's sampling and
the hint count move it by a few thousand gas), so sixteen give a mean that a typical one costs.

    python -m mldsa87_eval.hidden --out FILE [--keys 8 --per-key 2]
"""
from __future__ import annotations

import argparse
import json
import os
import random
import sys
from pathlib import Path

from . import mldsa87 as M
from .signer import MlDsaSigner

SCHEMA = "provably.fast/mldsa87-held-out/1"


def make(signer: MlDsaSigner, keys: int, per_key: int) -> dict:
    rng = random.SystemRandom()
    out: list[dict] = []
    for _ in range(keys):
        key = signer.keygen()
        for _ in range(per_key):
            signed = signer.sign(key, rng.randrange(M.FELT_PRIME))
            out.append({"message": hex(signed.message), "public_key": [hex(v) for v in signed.public_key],
                        "signature": [hex(v) for v in signed.signature]})
    return {"schema": SCHEMA, "cases": out}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--keys", type=int, default=8)
    parser.add_argument("--per-key", type=int, default=2)
    args = parser.parse_args(argv)
    if args.out.exists():
        raise SystemExit(f"{args.out} exists; a season's held-out set is made once")
    data = make(MlDsaSigner(), args.keys, args.per_key)
    args.out.write_text(json.dumps(data, indent=1) + "\n")
    os.chmod(args.out, 0o600)
    print(f"wrote {len(data['cases'])} held-out signatures")
    return 0


if __name__ == "__main__":
    sys.exit(main())

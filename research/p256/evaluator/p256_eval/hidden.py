"""Make the season's held-out signatures: fixed and valid, over held-out keys and transaction hashes.

    python -m p256_eval.hidden --out FILE [--keys 8 --signatures 16]
"""
from __future__ import annotations

import argparse
import json
import os
import random
import sys
from pathlib import Path

from . import p256 as P
from .signer import P256Signer

SCHEMA = "provably.fast/p256-held-out/1"


def make(signer: P256Signer, keys: int, signatures: int) -> dict:
    rng = random.SystemRandom()
    made = [signer.keygen() for _ in range(keys)]
    out = []
    for index in range(signatures):
        signed = signer.sign(made[index % keys], rng.randrange(P.FELT_PRIME))
        out.append({"message": hex(signed.message), "public_key": [hex(v) for v in signed.public_key],
                    "signature": [hex(v) for v in signed.signature]})
    return {"schema": SCHEMA, "cases": out}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--keys", type=int, default=8)
    parser.add_argument("--signatures", type=int, default=16)
    args = parser.parse_args(argv)
    if args.out.exists():
        raise SystemExit(f"{args.out} exists; a season's held-out set is made once")
    data = make(P256Signer(), args.keys, args.signatures)
    args.out.write_text(json.dumps(data, indent=1) + "\n")
    os.chmod(args.out, 0o600)
    print(f"wrote {len(data['cases'])} held-out signatures")
    return 0


if __name__ == "__main__":
    sys.exit(main())

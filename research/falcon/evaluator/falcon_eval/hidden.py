"""Make the season's held-out signatures: fixed, valid, and split between 8 and 9 SHAKE blocks in
the proportion random salts give (40.75% need 8), so the mean is what a typical signature costs.

    python -m falcon_eval.hidden --falcon-py DIR --out FILE [--keys 9 --eight 11 --nine 16]
"""
from __future__ import annotations

import argparse
import json
import os
import random
import sys
from pathlib import Path

from . import falcon512 as F
from .signer import FalconSigner

SCHEMA = "provably.fast/falcon-held-out/1"


def make(signer: FalconSigner, keys: int, eight: int, nine: int) -> dict:
    want = {8: eight, 9: nine}
    total = eight + nine
    per_key = -(-total // keys)
    rng = random.SystemRandom()
    out: list[dict] = []
    for _ in range(keys):
        key = signer.keygen()
        made = 0
        while made < per_key and len(out) < total:
            salt = os.urandom(F.SALT_BYTES)
            message = rng.randrange(F.FELT_PRIME)
            _, blocks = F.hash_to_point(message, salt)
            if want.get(blocks, 0) <= 0:
                continue
            signed = signer.sign(key, message, salt=salt)
            want[blocks] -= 1
            made += 1
            out.append({"message": hex(message), "public_key": [hex(v) for v in signed.public_key],
                        "signature": [hex(v) for v in signed.signature], "blocks": blocks})
    if len(out) != total:
        raise RuntimeError("could not fill the held-out set")
    return {"schema": SCHEMA, "cases": out}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--falcon-py", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--keys", type=int, default=9)
    parser.add_argument("--eight", type=int, default=11)
    parser.add_argument("--nine", type=int, default=16)
    args = parser.parse_args(argv)
    if args.out.exists():
        raise SystemExit(f"{args.out} exists; a season's held-out set is made once")
    data = make(FalconSigner(args.falcon_py), args.keys, args.eight, args.nine)
    args.out.write_text(json.dumps(data, indent=1) + "\n")
    os.chmod(args.out, 0o600)
    print(f"wrote {len(data['cases'])} held-out signatures")
    return 0


if __name__ == "__main__":
    sys.exit(main())

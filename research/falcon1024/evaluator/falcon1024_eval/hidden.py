"""Make the season's held-out signatures: fixed, valid, and split between 16 and 17 SHAKE blocks
in about the proportion random salts give (a third need 16), so the mean is what a typical
signature costs.

    python -m falcon1024_eval.hidden --falcon-py DIR --out FILE [--keys 8 --sixteen 8 --seventeen 16]
"""
from __future__ import annotations

import argparse
import json
import os
import random
import sys
from pathlib import Path

from . import falcon1024 as F
from .signer import FalconSigner

SCHEMA = "provably.fast/falcon1024-held-out/1"


def make(signer: FalconSigner, keys: int, sixteen: int, seventeen: int) -> dict:
    want = {16: sixteen, 17: seventeen}
    total = sixteen + seventeen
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
    parser.add_argument("--keys", type=int, default=8)
    parser.add_argument("--sixteen", type=int, default=8)
    parser.add_argument("--seventeen", type=int, default=16)
    args = parser.parse_args(argv)
    if args.out.exists():
        raise SystemExit(f"{args.out} exists; a season's held-out set is made once")
    data = make(FalconSigner(args.falcon_py), args.keys, args.sixteen, args.seventeen)
    args.out.write_text(json.dumps(data, indent=1) + "\n")
    os.chmod(args.out, 0o600)
    print(f"wrote {len(data['cases'])} held-out signatures")
    return 0


if __name__ == "__main__":
    sys.exit(main())

"""Signed inputs from the fixed boundary vectors, for tests that run without dilithium-py."""
from __future__ import annotations

import json
from pathlib import Path

from mldsa87_eval import mldsa87 as M
from mldsa87_eval.signer import Key, Signed

BOUNDARY = Path(__file__).parent / "data" / "boundary.json"


def entries() -> list[dict]:
    return json.loads(BOUNDARY.read_text())["cases"]


def signed(name: str) -> Signed:
    entry = next(e for e in entries() if e["name"] == name)
    pk = [int(v, 16) for v in entry["public_key"]]
    sig = [int(v, 16) for v in entry["signature"]]
    data = M.unpack_felts(sig, M.SIG_BYTES)
    return Signed(int(entry["message"], 16), pk, sig, max(abs(x) for x in M.z_coefficients(data)), data[-1])


def other_key() -> Key:
    """A public key that is not the fixtures' (its t1 bytes reversed)."""
    pk = M.unpack_felts(signed("hints_75").public_key, M.PK_BYTES)
    return Key(pk[:32] + pk[32:][::-1], b"")

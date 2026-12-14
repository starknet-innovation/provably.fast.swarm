"""The inputs every candidate must judge correctly: fresh signatures, a tampering of each part of a
signature (R, FORS, every hypertree layer's WOTS+ values and authentication path), the key, malformed
encodings, the season's fixture and every input past attacks have found.

Each case's expected verdict is the reference's (`slhdsa128s.verify_felts`); building a case whose
expectation disagrees with the reference is a bug and raises.
"""
from __future__ import annotations

import json
import random
from pathlib import Path

from . import slhdsa128s as S
from .cairo_tests import Case
from .signer import Key, Signed, SlhSigner

# Byte offsets into the 7,856-byte signature: R, then FORS (14 trees of a secret and 12 nodes), then
# seven XMSS signatures of 35 WOTS+ values and 9 nodes.
FORS_START = S.N
HT_START = S.N + S.FORS_BYTES
SPOTS = {
    "r": 0,
    "fors_secret": FORS_START,
    "fors_auth": HT_START - 1,
    "wots_layer0": HT_START,
    "wots_checksum": HT_START + (S.LEN - 1) * S.N,
    "auth_layer3": HT_START + 3 * S.XMSS_BYTES + S.LEN * S.N,
    "top_layer": S.SIG_BYTES - 1,
}


def _case(name: str, message: int, public_key: list[int], signature: list[int], expect: bool | None) -> Case:
    verdict = S.verify_felts(message, public_key, signature).valid
    if expect is not None and verdict != expect:
        raise AssertionError(f"case {name}: the reference says {verdict}, expected {expect}")
    return Case(name, message, tuple(public_key), tuple(signature), expect)


def from_signed(name: str, signed: Signed, expect: bool | None) -> Case:
    return _case(name, signed.message, signed.public_key, signed.signature, expect)


def flip_byte(felts: list[int], total: int, offset: int, mask: int = 1) -> list[int]:
    """The felts of the same bytes with one byte's bits changed."""
    data = bytearray(S.unpack_felts(felts, total))
    data[offset] ^= mask
    return S.pack_felts(bytes(data))


def tamperings(prefix: str, signed: Signed, other: Key) -> list[Case]:
    m, pk, sig = signed.message, list(signed.public_key), list(signed.signature)
    out = [_case(f"{prefix}_message", (m + 1) % S.FELT_PRIME, pk, sig, False),
           _case(f"{prefix}_swap", m, pk, [sig[1], sig[0]] + sig[2:], False),
           _case(f"{prefix}_other_key", m, other.public_key, sig, False),
           _case(f"{prefix}_key_root", m, flip_byte(pk, S.PK_BYTES, S.PK_BYTES - 1), sig, False),
           _case(f"{prefix}_key_seed", m, flip_byte(pk, S.PK_BYTES, 0), sig, False)]
    out += [_case(f"{prefix}_{spot}", m, pk, flip_byte(sig, S.SIG_BYTES, offset), False) for spot, offset in SPOTS.items()]
    return out


def malformed(prefix: str, signed: Signed) -> list[Case]:
    m, pk, sig = signed.message, list(signed.public_key), list(signed.signature)
    last = S.SIG_BYTES - S.FELT_BYTES * (S.SIG_FELTS - 1)
    return [
        _case(f"{prefix}_short_key", m, pk[:1], sig, False),
        _case(f"{prefix}_long_key", m, pk + [0], sig, False),
        _case(f"{prefix}_short_sig", m, pk, sig[:-1], False),
        _case(f"{prefix}_long_sig", m, pk, sig + [0], False),
        _case(f"{prefix}_bit_above_last", m, pk, sig[:-1] + [sig[-1] + (1 << (8 * last))], False),
        _case(f"{prefix}_bit_above_full", m, pk, [sig[0] + (1 << 248)] + sig[1:], False),
        _case(f"{prefix}_key_bit_above", m, [pk[0], pk[1] + (1 << 8)], sig, False),
    ]


def fresh(signer: SlhSigner, keys: int, rng: random.Random) -> list[Case]:
    """Fresh keys and messages for this run only: valid signatures, then tamperings of one per key."""
    made = [signer.keygen() for _ in range(max(keys, 2))]
    out: list[Case] = []
    for index, key in enumerate(made):
        other = made[(index + 1) % len(made)]
        signed = [signer.sign(key, rng.randrange(S.FELT_PRIME)) for _ in range(2)]
        out += [from_signed(f"fresh{index}_valid{j}", s, True) for j, s in enumerate(signed)]
        out += tamperings(f"fresh{index}", signed[0], other)
        if index == 0:
            out += malformed(f"fresh{index}", signed[1])
    return out


def season_fixture(path: Path) -> list[Case]:
    data = json.loads(path.read_text())
    pk = [int(v, 16) for v in data["public_key"]]
    sig = [int(v, 16) for v in data["signature"]]
    m = int(data["message"])
    return [_case("season_fixture", m, pk, sig, True),
            _case("season_fixture_message", (m + 1) % S.FELT_PRIME, pk, sig, False)]


def load(path: Path, prefix: str, expect_valid: bool | None = None) -> list[Case]:
    """Cases from a JSON file of {message, public_key, signature} entries."""
    data = json.loads(path.read_text())
    out: list[Case] = []
    for index, entry in enumerate(data.get("cases", [])):
        message = int(entry["message"], 0) if isinstance(entry["message"], str) else int(entry["message"])
        pk = [int(v, 0) if isinstance(v, str) else int(v) for v in entry["public_key"]]
        sig = [int(v, 0) if isinstance(v, str) else int(v) for v in entry["signature"]]
        expect = expect_valid if expect_valid is not None else S.verify_felts(message, pk, sig).valid
        out.append(_case(f"{prefix}{index:03d}", message, pk, sig, expect))
    return out

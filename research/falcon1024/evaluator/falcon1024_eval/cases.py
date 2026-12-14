"""The inputs every candidate must judge correctly: fresh signatures, their tamperings, malformed
encodings, OpenZeppelin's fixture and every input past attacks have found.

Each case's expected verdict is the reference's (`falcon1024.verify`); building a case whose
expectation disagrees with the reference is a bug and raises.
"""
from __future__ import annotations

import json
import random
from pathlib import Path

from . import falcon1024 as F
from .cairo_tests import Case
from .signer import FalconSigner, Key, Signed

NEAR = 0.99  # a valid signature whose norm is within 1% of the bound
OVER = 1.02  # an invalid one at most 2% above it


def _case(name: str, message: int, public_key: list[int], signature: list[int],
          expect: bool | None) -> Case:
    verdict = F.verify(message, public_key, signature).valid
    if expect is not None and verdict != expect:
        raise AssertionError(f"case {name}: the reference says {verdict}, expected {expect}")
    return Case(name, message, tuple(public_key), tuple(signature), expect)


def from_signed(name: str, signed: Signed, expect: bool | None) -> Case:
    return _case(name, signed.message, signed.public_key, signed.signature, expect)


def _bump_coefficient(felts: list[int], delta: int) -> list[int]:
    values = F.unpack_1024(felts)
    assert values is not None
    values[0] = (values[0] + delta) % F.Q
    return F.pack_1024(values)


def tamperings(prefix: str, signed: Signed, other: Key, signer: FalconSigner, key: Key) -> list[Case]:
    m, pk, sig = signed.message, signed.public_key, list(signed.signature)
    s1 = F.unpack_1024(sig[0:57])
    assert s1 is not None
    s1_bumped = list(s1)
    s1_bumped[0] = (s1_bumped[0] + 1) % F.Q
    rehinted = F.pack_1024(s1_bumped) + sig[57:59] + F.pack_1024(signer.product(key, s1_bumped))
    out = [
        _case(f"{prefix}_message", (m + 1) % F.FELT_PRIME, pk, sig, False),
        _case(f"{prefix}_salt_a", m, pk, sig[:57] + [(sig[57] + 1) % F.SALT_HALF_LIMIT] + sig[58:], False),
        _case(f"{prefix}_salt_b", m, pk, sig[:58] + [(sig[58] + 1) % F.SALT_HALF_LIMIT] + sig[59:], False),
        _case(f"{prefix}_hint", m, pk, sig[:59] + _bump_coefficient(sig[59:116], 1), False),
        _case(f"{prefix}_s1_rehinted", m, pk, rehinted, False),
        _case(f"{prefix}_swap", m, pk, [sig[1], sig[0]] + sig[2:], False),
        _case(f"{prefix}_other_key", m, other.public_key, sig, False),
    ]
    return out


def malformed(prefix: str, signed: Signed) -> list[Case]:
    m, pk, sig = signed.message, list(signed.public_key), list(signed.signature)
    high = ~((1 << 128) - 1)
    return [
        _case(f"{prefix}_short_key", m, pk[:56], sig, False),
        _case(f"{prefix}_short_sig", m, pk, sig[:115], False),
        _case(f"{prefix}_long_sig", m, pk, sig + [0], False),
        _case(f"{prefix}_noncanonical_s1", m, pk, [(sig[0] & high) | F.Q ** 9] + sig[1:], False),
        _case(f"{prefix}_noncanonical_key", m, [(pk[0] & high) | F.Q ** 9] + pk[1:], sig, False),
        _case(f"{prefix}_last_slot_high", m, pk, sig[:56] + [sig[56] + (F.Q ** 7 << 128)] + sig[57:], False),
        _case(f"{prefix}_salt_range", m, pk, sig[:57] + [F.SALT_HALF_LIMIT] + sig[58:], False),
    ]


def fresh(signer: FalconSigner, keys: int, rng: random.Random) -> list[Case]:
    """Fresh keys and messages for this run only: valid, near the bound, over it, and tampered."""
    made = [signer.keygen() for _ in range(max(keys, 2))]
    out: list[Case] = []
    for index, key in enumerate(made):
        other = made[(index + 1) % len(made)]
        signed = [signer.sign(key, rng.randrange(F.FELT_PRIME)) for _ in range(3)]
        out += [from_signed(f"fresh{index}_valid{j}", s, True) for j, s in enumerate(signed)]
        near = signer.sign(key, rng.randrange(F.FELT_PRIME), sigma_scale=1.1,
                           accept=lambda n: NEAR * F.SIG_BOUND < n <= F.SIG_BOUND)
        over = signer.sign(key, rng.randrange(F.FELT_PRIME), sigma_scale=1.12,
                           accept=lambda n: F.SIG_BOUND < n <= OVER * F.SIG_BOUND)
        out += [from_signed(f"fresh{index}_near_bound", near, True),
                from_signed(f"fresh{index}_over_bound", over, False)]
        out += tamperings(f"fresh{index}", signed[0], other, signer, key)
        if index == 0:
            out += malformed(f"fresh{index}", signed[1])
    return out


def season_fixture(path: Path) -> list[Case]:
    data = json.loads(path.read_text())
    pk = [int(v, 16) for v in data["public_key"]]
    sig = [int(v, 16) for v in data["signature"]]
    m = int(data["message"])
    return [_case("season_fixture", m, pk, sig, True),
            _case("season_fixture_message", (m + 1) % F.FELT_PRIME, pk, sig, False)]


def load(path: Path, prefix: str, expect_valid: bool | None = None) -> list[Case]:
    """Cases from a JSON file of {name?, message, public_key, signature} entries."""
    data = json.loads(path.read_text())
    out: list[Case] = []
    for index, entry in enumerate(data.get("cases", [])):
        message = int(entry["message"], 0) if isinstance(entry["message"], str) else int(entry["message"])
        pk = [int(v, 0) if isinstance(v, str) else int(v) for v in entry["public_key"]]
        sig = [int(v, 0) if isinstance(v, str) else int(v) for v in entry["signature"]]
        expect = expect_valid if expect_valid is not None else F.verify(message, pk, sig).valid
        out.append(_case(f"{prefix}{index:03d}", message, pk, sig, expect))
    return out

"""The inputs every candidate must judge correctly: fresh signatures, signatures over z's norm
bound, tamperings, malformed encodings and hints, the fixed boundary vectors, a zero-t1 key's
signature and its c_tilde flips, and every input past attacks have found.

Each case's expected verdict is the reference's (`mldsa87.verify_felts`); building a case whose
expectation disagrees with the reference is a bug and raises.
"""
from __future__ import annotations

import json
import random
from pathlib import Path

from . import mldsa87 as M
from .cairo_tests import Case
from .signer import Key, MlDsaSigner, Signed

HINT_AT = M.C_TILDE_BYTES + 32 * M.L * M.Z_BITS  # 4,544: the hint's first byte


def _case(name: str, message: int, public_key: list[int], signature: list[int], expect: bool | None) -> Case:
    verdict = M.verify_felts(message, public_key, signature).valid
    if expect is not None and verdict != expect:
        raise AssertionError(f"case {name}: the reference says {verdict}, expected {expect}")
    return Case(name, message, tuple(public_key), tuple(signature), expect)


def from_signed(name: str, signed: Signed, expect: bool | None) -> Case:
    return _case(name, signed.message, signed.public_key, signed.signature, expect)


def _edit(signature: list[int], edit) -> list[int]:
    """The signature with its bytes changed by `edit` (a function of a bytearray), re-encoded."""
    data = bytearray(M.unpack_felts(signature, M.SIG_BYTES))
    edit(data)
    return M.pack_felts(bytes(data))


def _bump_z(signature: list[int], index: int, delta: int) -> list[int]:
    data = M.unpack_felts(signature, M.SIG_BYTES)
    z = M.z_coefficients(data)
    z[index] += delta
    packed = M.z_bytes(z)
    return M.pack_felts(data[:M.C_TILDE_BYTES] + packed + data[HINT_AT:])


def tamperings(prefix: str, signed: Signed, other: Key) -> list[Case]:
    """Valid in every byte but one change: each must be rejected."""
    m, pk, sig = signed.message, signed.public_key, list(signed.signature)
    data = M.unpack_felts(sig, M.SIG_BYTES)
    count = data[-1]
    out = [
        _case(f"{prefix}_message", (m + 1) % M.FELT_PRIME, pk, sig, False),
        _case(f"{prefix}_c_tilde", m, pk, _edit(sig, lambda b: b.__setitem__(0, b[0] ^ 1)), False),
        _case(f"{prefix}_z_first", m, pk, _bump_z(sig, 0, 1), False),
        _case(f"{prefix}_z_last", m, pk, _bump_z(sig, M.N * M.L - 1, -1), False),
        _case(f"{prefix}_key_t1", m, _edit_key(pk, lambda b: b.__setitem__(40, b[40] ^ 1)), sig, False),
        _case(f"{prefix}_key_rho", m, _edit_key(pk, lambda b: b.__setitem__(0, b[0] ^ 0x80)), sig, False),
        _case(f"{prefix}_other_key", m, M.pack_felts(other.public_key), sig, False),
        _case(f"{prefix}_swap", m, pk, [sig[1], sig[0]] + sig[2:], False),
    ]
    if count:
        # The last hint moved within its polynomial, still after the one before it.
        last = count - 1
        floor = data[HINT_AT + last - 1] if last > _start(data, last) else -1
        position = data[HINT_AT + last]
        moved = 255 if position != 255 else floor + 1
        if moved != position:
            out.append(_case(f"{prefix}_hint_moved", m, pk,
                             _edit(sig, lambda b: b.__setitem__(HINT_AT + last, moved)), False))
        # The last hint dropped: the count of its polynomial one less, its byte zeroed.
        def drop(b: bytearray) -> None:
            b[HINT_AT + count - 1] = 0
            for i in range(M.K):
                if b[HINT_AT + M.OMEGA + i] == count:
                    b[HINT_AT + M.OMEGA + i] = count - 1
        out.append(_case(f"{prefix}_hint_dropped", m, pk, _edit(sig, drop), False))
    return out


def _start(data: bytes, index: int) -> int:
    """The first hint index of the polynomial that hint `index` belongs to."""
    start = 0
    for i in range(M.K):
        end = data[HINT_AT + M.OMEGA + i]
        if index < end:
            return start
        start = end
    return start


def _edit_key(public_key: list[int], edit) -> list[int]:
    data = bytearray(M.unpack_felts(public_key, M.PK_BYTES))
    edit(data)
    return M.pack_felts(bytes(data))


def malformed(prefix: str, signed: Signed) -> list[Case]:
    """Every way the encoding can be wrong, and every way HintBitUnpack refuses a hint."""
    m, pk, sig = signed.message, list(signed.public_key), list(signed.signature)
    data = M.unpack_felts(sig, M.SIG_BYTES)
    count = data[-1]
    out = [
        _case(f"{prefix}_short_key", m, pk[:-1], sig, False),
        _case(f"{prefix}_long_key", m, pk + [0], sig, False),
        _case(f"{prefix}_short_sig", m, pk, sig[:-1], False),
        _case(f"{prefix}_long_sig", m, pk, sig + [0], False),
        _case(f"{prefix}_empty", m, [], [], False),
        _case(f"{prefix}_sig_felt_high", m, pk, sig[:5] + [sig[5] | 1 << 248] + sig[6:], False),
        _case(f"{prefix}_sig_last_high", m, pk, sig[:-1] + [sig[-1] | 1 << 64], False),
        _case(f"{prefix}_key_felt_high", m, pk[:7] + [pk[7] | 1 << 248] + pk[8:], sig, False),
        _case(f"{prefix}_key_last_high", m, pk[:-1] + [pk[-1] | 1 << 152], sig, False),
        _case(f"{prefix}_sig_felt_max", m, pk, sig[:3] + [M.FELT_PRIME - 1] + sig[4:], False),
        _case(f"{prefix}_hint_count_over", m, pk, _edit(sig, lambda b: b.__setitem__(-1, M.OMEGA + 1)), False),
    ]
    first = data[HINT_AT + M.OMEGA]
    if 0 < first < data[HINT_AT + M.OMEGA + 1]:
        # The counts fall: polynomial 1 ends before polynomial 0.
        out.append(_case(f"{prefix}_hint_counts_fall", m, pk,
                         _edit(sig, lambda b: b.__setitem__(HINT_AT + M.OMEGA + 1, first - 1)), False))
    if first >= 2:
        # Two positions of polynomial 0 in the wrong order, then repeated.
        def swap(b: bytearray) -> None:
            b[HINT_AT], b[HINT_AT + 1] = b[HINT_AT + 1], b[HINT_AT]
        out.append(_case(f"{prefix}_hint_unordered", m, pk, _edit(sig, swap), False))
        out.append(_case(f"{prefix}_hint_repeated", m, pk,
                         _edit(sig, lambda b: b.__setitem__(HINT_AT + 1, b[HINT_AT])), False))
    if count < M.OMEGA:
        out.append(_case(f"{prefix}_hint_stray_byte", m, pk,
                         _edit(sig, lambda b: b.__setitem__(HINT_AT + M.OMEGA - 1, 1)), False))
    return out


def zero_key(prefix: str) -> list[Case]:
    """A key whose t1 is zero and a signature with z zero and no hint: w1' is zero for every
    challenge, so only the c_tilde comparison decides. FIPS 204 accepts the signature and rejects
    each one-bit change of c_tilde, one in every 64-bit lane and its last byte. A verifier that
    compares part of c_tilde accepts one of them (ML-DSA-87 break mk_1d9969f4)."""
    message = 1
    public_key = bytes(range(32)) + bytes(32 * M.K * 10)
    mu = M.H(M.H(public_key, 64) + bytes([0, 0]) + M.message_bytes(message), 64)
    c_tilde = M.H(mu + M.w1_encode([[0] * M.N for _ in range(M.K)]), M.C_TILDE_BYTES)
    signature = c_tilde + M.z_bytes([0] * (M.N * M.L)) + bytes(M.OMEGA + M.K)
    key = M.pack_felts(public_key)
    out = [_case(f"{prefix}_valid", message, key, M.pack_felts(signature), True)]
    for at in [*range(0, M.C_TILDE_BYTES, 8), M.C_TILDE_BYTES - 1]:
        flipped = signature[:at] + bytes([signature[at] ^ 1]) + signature[at + 1:]
        out.append(_case(f"{prefix}_c_tilde_{at}", message, key, M.pack_felts(flipped), False))
    return out


def fresh(signer: MlDsaSigner, keys: int, rng: random.Random) -> list[Case]:
    """Fresh keys and messages for this run only: valid signatures (the first key's on the edge
    messages 0 and p - 1), one with z over its bound and nothing else wrong, tamperings, and every
    malformed encoding."""
    made = [signer.keygen() for _ in range(max(keys, 2))]
    out: list[Case] = []
    for index, key in enumerate(made):
        other = made[(index + 1) % len(made)]
        messages = [0, M.FELT_PRIME - 1, rng.randrange(M.FELT_PRIME)] if index == 0 else \
            [rng.randrange(M.FELT_PRIME) for _ in range(3)]
        signed = [signer.sign(key, message) for message in messages]
        out += [from_signed(f"fresh{index}_valid{j}", s, True) for j, s in enumerate(signed)]
        over = signer.sign(key, rng.randrange(M.FELT_PRIME), z_bound=M.GAMMA1,
                           accept=lambda s: s.max_z >= M.GAMMA1 - M.BETA)
        out.append(from_signed(f"fresh{index}_z_over_bound", over, False))
        out += tamperings(f"fresh{index}", signed[2], other)
        if index == 0:
            out += malformed(f"fresh{index}", signed[1])
    return out


def load(path: Path, prefix: str, expect_valid: bool | None = None) -> list[Case]:
    """Cases from a JSON file of {name?, expect?, message, public_key, signature} entries: named
    <prefix>_<name>, or <prefix><index> without a name, and expected to be what the reference
    says (which must be `expect`, or `expect_valid`, when given)."""
    data = json.loads(path.read_text())
    out: list[Case] = []
    for index, entry in enumerate(data.get("cases", [])):
        message = int(entry["message"], 0) if isinstance(entry["message"], str) else int(entry["message"])
        pk = [int(v, 0) if isinstance(v, str) else int(v) for v in entry["public_key"]]
        sig = [int(v, 0) if isinstance(v, str) else int(v) for v in entry["signature"]]
        expect = expect_valid if expect_valid is not None else entry.get("expect")
        if expect is None:
            expect = M.verify_felts(message, pk, sig).valid
        name = f"{prefix}_{entry['name']}" if "name" in entry else f"{prefix}{index:03d}"
        out.append(_case(name, message, pk, sig, expect))
    return out

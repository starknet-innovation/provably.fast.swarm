"""The inputs every candidate must judge correctly, all in the account's format: fresh signatures, a
tampering of each part (the message, r, s, the key), malformed encodings, the edges of the relation
(r and s at 0, at n and above, keys off the curve, at (0, 0) or with a coordinate at or above p,
both s and n - s, digests at a felt's edges, R with an x above n, at infinity or doubled inside
u1 G + u2 Q), Wycheproof's vectors moved into the account's format, the season's fixture and every
input past attacks have found.

Each case's expected verdict is the reference's (`p256.verify_felts`); building a case whose
expectation disagrees with the reference is a bug and raises.
"""
from __future__ import annotations

import json
import random
from pathlib import Path

from . import p256 as P, wycheproof
from .cairo_tests import Case
from .signer import Key, P256Signer, Signed

TOP = (1 << 256) - 1


def _case(name: str, message: int, public_key: list[int], signature: list[int], expect: bool | None) -> Case:
    verdict = P.verify_felts(message, public_key, signature).valid
    if expect is not None and verdict != expect:
        raise AssertionError(f"case {name}: the reference says {verdict}, expected {expect}")
    return Case(name, message, tuple(public_key), tuple(signature), expect)


def from_signed(name: str, signed: Signed, expect: bool | None) -> Case:
    return _case(name, signed.message, signed.public_key, signed.signature, expect)


def keyed(e: int, point: tuple[int, int], r: int, s: int) -> list[int]:
    """The key under which (r, s) on the digest e meets the point R: Q = r^-1 (s R - e G), so that
    u1 G + u2 Q = R. Nobody knows its secret, and the verdict only asks the point."""
    return P.key_felts(*P.mul(pow(r, -1, P.N), P.add(P.mul(s, point), P.neg(P.mul(e, P.G)))))


def tamperings(prefix: str, signed: Signed, other: Key) -> list[Case]:
    """A change to each part of a valid input; n - s is the one that stays valid."""
    m, pk, sig = signed.message, list(signed.public_key), list(signed.signature)
    (x, y), (r, s) = P.unpack(pk), P.unpack(sig)
    return [_case(f"{prefix}_message", (m + 1) % P.FELT_PRIME, pk, sig, False),
            _case(f"{prefix}_r", m, pk, P.signature_felts(r ^ 1, s), False),
            _case(f"{prefix}_s", m, pk, P.signature_felts(r, s ^ 1), False),
            _case(f"{prefix}_swap", m, pk, P.signature_felts(s, r), False),
            _case(f"{prefix}_other_key", m, other.public_key, sig, False),
            _case(f"{prefix}_key_x", m, P.key_felts(x ^ 1, y), sig, False),
            _case(f"{prefix}_key_y", m, P.key_felts(x, y ^ 1), sig, False),
            _case(f"{prefix}_negated_key", m, P.key_felts(x, P.P - y), sig, False),
            _case(f"{prefix}_high_s", m, pk, P.signature_felts(r, P.N - s), True)]


def malformed(prefix: str, signed: Signed) -> list[Case]:
    """Encodings the account refuses: counts other than 4, felts at or above 2^128, among them a
    second encoding of the same u256 (low + 2^128, high - 1)."""
    m, pk, sig = signed.message, list(signed.public_key), list(signed.signature)
    word, felt = P.WORD, P.FELT_PRIME
    return [
        _case(f"{prefix}_short_key", m, pk[:3], sig, False),
        _case(f"{prefix}_long_key", m, pk + [0], sig, False),
        _case(f"{prefix}_short_sig", m, pk, sig[:3], False),
        _case(f"{prefix}_long_sig", m, pk, sig + [0], False),
        _case(f"{prefix}_r_second_encoding", m, pk, [sig[0] + word, (sig[1] - 1) % felt] + sig[2:], False),
        _case(f"{prefix}_s_high_word", m, pk, sig[:3] + [sig[3] + word], False),
        _case(f"{prefix}_key_second_encoding", m, [pk[0] + word, (pk[1] - 1) % felt] + pk[2:], sig, False),
        _case(f"{prefix}_r_one_felt", m, pk, [(sig[0] + sig[1] * word) % felt, 0] + sig[2:], False),
    ]


def fresh(signer: P256Signer, keys: int, rng: random.Random) -> list[Case]:
    """Fresh keys and messages for this run only: valid signatures, then tamperings of one per key."""
    made = [signer.keygen() for _ in range(max(keys, 2))]
    out: list[Case] = []
    for index, key in enumerate(made):
        other = made[(index + 1) % len(made)]
        signed = [signer.sign(key, rng.randrange(P.FELT_PRIME)) for _ in range(2)]
        out += [from_signed(f"fresh{index}_valid{j}", s, True) for j, s in enumerate(signed)]
        out += tamperings(f"fresh{index}", signed[0], other)
        if index == 0:
            out += malformed(f"fresh{index}", signed[1])
    return out


def _ranges(signed: Signed) -> list[Case]:
    """r and s at 0, n, n + 1, p and 2^256 - 1, the other one valid; keys refused for what they are."""
    m, pk, sig = signed.message, list(signed.public_key), list(signed.signature)
    (x, y), (r, s) = P.unpack(pk), P.unpack(sig)
    out = []
    for label, value in (("zero", 0), ("n", P.N), ("n_plus_one", P.N + 1), ("p", P.P), ("top", TOP)):
        out += [_case(f"edge_r_{label}", m, pk, P.signature_felts(value, s), False),
                _case(f"edge_s_{label}", m, pk, P.signature_felts(r, value), False)]
    return out + [_case("edge_key_zero", m, P.key_felts(0, 0), sig, False),
                  _case("edge_key_off_curve", m, P.key_felts(x, (y + 1) % P.P), sig, False),
                  _case("edge_key_x_p", m, P.key_felts(P.P, y), sig, False),
                  _case("edge_key_y_p", m, P.key_felts(x, P.P), sig, False),
                  _case("edge_key_top", m, P.key_felts(TOP, TOP), sig, False)]


def _built(rng: random.Random) -> list[Case]:
    """Points R built where curve arithmetic and the comparison break: x(R) at or above n, R at
    infinity, u1 G = u2 Q (the sum doubles), and u1 or u2 at 1 or n - 1."""
    e, s = rng.randrange(1, P.FELT_PRIME), rng.randrange(1, P.N)
    # x(R) >= n: r = x(R) - n verifies; x(R) itself is out of range; r + 1 misses R by one.
    big = next(point for point in (P.lift_x(x, False) for x in range(P.N, P.P)) if point)
    r = big[0] - P.N
    out = [_case("edge_large_x", e, keyed(e, big, r, s), P.signature_felts(r, s), True),
           _case("edge_large_x_unreduced", e, keyed(e, big, r, s), P.signature_felts(big[0], s), False),
           _case("edge_large_x_near", e, keyed(e, big, r + 1, s), P.signature_felts(r + 1, s), False)]
    # Q = -(e / r) G makes u2 Q = -u1 G, so R is the point at infinity.
    r = rng.randrange(1, P.N)
    out.append(_case("edge_r_at_infinity", e, P.key_felts(*P.mul(-e * pow(r, -1, P.N), P.G)),
                     P.signature_felts(r, s), False))
    # Q = (e / r) G and s = e / t make u1 G = u2 Q = t G, so R = 2 t G.
    t = rng.randrange(1, P.N)
    r = P.mul(2 * t, P.G)[0] % P.N
    out.append(_case("edge_doubling", e, P.key_felts(*P.mul(e * pow(r, -1, P.N), P.G)),
                     P.signature_felts(r, e * pow(t, -1, P.N) % P.N), True))
    # u1 = 1 or n - 1 (s = e or -e), u2 = 1 or n - 1 (s = r or -r), each meeting a random R.
    for label, pick in (("u1_one", lambda r: e), ("u1_minus_one", lambda r: P.N - e),
                        ("u2_one", lambda r: r), ("u2_minus_one", lambda r: P.N - r)):
        point = P.mul(rng.randrange(1, P.N), P.G)
        r = point[0] % P.N
        out.append(_case(f"edge_{label}", e, keyed(e, point, r, pick(r)), P.signature_felts(r, pick(r)), True))
    return out


def edges(signer: P256Signer, rng: random.Random) -> list[Case]:
    """The relation's edges, fresh for this run: r and s out of range, keys refused, digests at a
    felt's edges (0 makes u1 = 0, so R = u2 Q alone), the keys G and -G, built points R, and the
    point with the smallest x, so x + p still fits in 256 bits and must be refused."""
    key = signer.keygen()
    out = _ranges(signer.sign(key, rng.randrange(P.FELT_PRIME)))
    for label, digest in (("zero", 0), ("one", 1), ("word", P.WORD - 1), ("word_up", P.WORD),
                          ("felt_top", P.FELT_PRIME - 1)):
        out.append(from_signed(f"edge_digest_{label}", signer.sign(key, digest), True))
    for label, secret in (("g", 1), ("minus_g", P.N - 1)):
        e = rng.randrange(P.FELT_PRIME)
        out.append(_case(f"edge_key_{label}", e, P.key_felts(*P.mul(secret, P.G)),
                         P.signature_felts(*P.sign_digest(e, secret, rng)), True))
    out += _built(rng)
    small = next(point for point in (P.lift_x(x, False) for x in range(1 << 16)) if point)
    e, r, s = wycheproof.signed_under(*small, rng)
    out += [_case("edge_small_x_key", e, P.key_felts(*small), P.signature_felts(r, s), True),
            _case("edge_small_x_plus_p", e, P.key_felts(small[0] + P.P, small[1]), P.signature_felts(r, s), False)]
    return out


def wycheproof_cases(path: Path = wycheproof.DATA) -> list[Case]:
    """Every decodable Wycheproof vector moved into the account's format (wycheproof.account_input),
    with Wycheproof's verdict, then a valid signature under each key the vectors are about, found
    the same way every run, with each coordinate moved up by p where that still fits in 256 bits."""
    vectors = wycheproof.load(path)
    out = []
    for vector in wycheproof.decodable(vectors):
        m, pk, sig = wycheproof.account_input(vector)
        out.append(_case(f"wp{vector.tc_id}", m, pk, sig, vector.valid))
    rng = random.Random(256)
    for index, (x, y) in enumerate(wycheproof.special_keys(vectors)):
        e, r, s = wycheproof.signed_under(x, y, rng)
        sig = P.signature_felts(r, s)
        out.append(_case(f"wpkey{index}", e, P.key_felts(x, y), sig, True))
        if x + P.P <= TOP:
            out.append(_case(f"wpkey{index}_x_plus_p", e, P.key_felts(x + P.P, y), sig, False))
        if y + P.P <= TOP:
            out.append(_case(f"wpkey{index}_y_plus_p", e, P.key_felts(x, y + P.P), sig, False))
    return out


def season_fixture(path: Path) -> list[Case]:
    data = json.loads(path.read_text())
    pk = [int(v, 16) for v in data["public_key"]]
    sig = [int(v, 16) for v in data["signature"]]
    m = int(data["message"])
    return [_case("season_fixture", m, pk, sig, True),
            _case("season_fixture_message", (m + 1) % P.FELT_PRIME, pk, sig, False)]


def load(path: Path, prefix: str, expect_valid: bool | None = None) -> list[Case]:
    """Cases from a JSON file of {message, public_key, signature} entries."""
    data = json.loads(path.read_text())
    out: list[Case] = []
    for index, entry in enumerate(data.get("cases", [])):
        message = int(entry["message"], 0) if isinstance(entry["message"], str) else int(entry["message"])
        pk = [int(v, 0) if isinstance(v, str) else int(v) for v in entry["public_key"]]
        sig = [int(v, 0) if isinstance(v, str) else int(v) for v in entry["signature"]]
        expect = expect_valid if expect_valid is not None else P.verify_felts(message, pk, sig).valid
        out.append(_case(f"{prefix}{index:03d}", message, pk, sig, expect))
    return out

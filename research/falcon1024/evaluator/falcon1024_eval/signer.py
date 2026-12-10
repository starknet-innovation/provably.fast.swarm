"""Falcon-1024 signatures in the season's packed layout, from falcon.py's reference signer.

The evaluator signs with falcon.py (github.com/tprest/falcon.py, MIT) at the commit its image
pins: NTRU key generation and the ffSampling trapdoor sampler. Each signature is re-checked
with `falcon1024.verify` before use, so the signer and the reference can never disagree
silently.

`sigma_scale` above 1 samples with a wider Gaussian. Such signatures still satisfy
s0 + s1 * h = point, but their norm lands near or above the bound, which is how the evaluator
builds signatures that a correct verifier must reject for their norm alone.
"""
from __future__ import annotations

import importlib
import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from . import falcon1024 as F


@dataclass(frozen=True)
class Key:
    secret: tuple
    h: list[int]
    public_key: list[int]


@dataclass(frozen=True)
class Signed:
    message: int
    public_key: list[int]
    signature: list[int]
    norm: int
    blocks: int


class FalconSigner:
    """falcon.py, imported from the directory that holds its modules."""

    def __init__(self, falcon_py: Path) -> None:
        path = str(Path(falcon_py).resolve())
        if path not in sys.path:
            sys.path.insert(0, path)
        self._falcon = importlib.import_module("falcon")
        self._ntt = importlib.import_module("ntt")
        self._fft = importlib.import_module("fft")
        self._ffs = importlib.import_module("ffsampling")
        self._scheme = self._falcon.Falcon(F.N)
        if self._scheme.param.sig_bound != F.SIG_BOUND:
            raise RuntimeError("falcon.py's Falcon-1024 bound differs from the reference")

    def keygen(self) -> Key:
        secret, _ = self._scheme.keygen()
        f, g = secret[0], secret[1]
        h = self._ntt.div_zq(g, f)
        h_ntt = self._ntt.ntt(h)
        if h_ntt != F.ntt(h):
            raise RuntimeError("the reference NTT order differs from falcon.py's")
        return Key(secret, h, F.pack_1024(h_ntt))

    def product(self, key: Key, s1: list[int]) -> list[int]:
        """s1 * h in Z_q[x]/(x^1024 + 1): the hint a signature carries."""
        return self._ntt.mul_zq(s1, key.h)

    def _tree(self, key: Key, sigma_scale: float):
        if sigma_scale == 1.0:
            return key.secret[5]
        f, g, big_f, big_g = key.secret[:4]
        fft, neg = self._fft.fft, self._fft.neg
        basis = [[g, neg(f)], [big_g, neg(big_f)]]
        gram_fft = [[fft(e) for e in row] for row in self._ffs.gram(basis)]
        tree = self._ffs.ffldl_fft(gram_fft)
        self._falcon.normalize_tree(tree, self._scheme.param.sigma * sigma_scale)
        return tree

    def sign(self, key: Key, message: int, salt: bytes | None = None, sigma_scale: float = 1.0,
             accept: Callable[[int], bool] = lambda norm: norm <= F.SIG_BOUND,
             max_tries: int = 100_000) -> Signed:
        if not 0 <= message < F.FELT_PRIME:
            raise ValueError("message must be a felt")
        salt = salt if salt is not None else os.urandom(F.SALT_BYTES)
        point, blocks = F.hash_to_point(message, salt)
        if point != self._scheme.__hash_to_point__(message.to_bytes(32, "little"), salt):
            raise RuntimeError("the reference hash-to-point differs from falcon.py's")
        tree = self._tree(key, sigma_scale)
        b0_fft = key.secret[4]
        for _ in range(max_tries):
            try:
                s = self._scheme.__sample_preimage__(b0_fft, tree, point)
            except ValueError:  # falcon.py's sampler fails on some draws at a scaled sigma (a negative shift)
                continue
            norm = sum(c * c for c in s[0]) + sum(c * c for c in s[1])
            if accept(norm):
                break
        else:
            raise RuntimeError("no sample met the norm condition")
        s1 = [c % F.Q for c in s[1]]
        hint = self._ntt.mul_zq(s1, key.h)
        salt_a = int.from_bytes(salt[:20], "little")
        salt_b = int.from_bytes(salt[20:], "little")
        signature = F.pack_1024(s1) + [salt_a, salt_b] + F.pack_1024(hint)
        verdict = F.verify(message, key.public_key, signature)
        if verdict.norm not in (0, norm) or verdict.valid != (norm <= F.SIG_BOUND):
            raise RuntimeError("the reference disagrees with the sampler about this signature")
        return Signed(message, key.public_key, signature, norm, blocks)

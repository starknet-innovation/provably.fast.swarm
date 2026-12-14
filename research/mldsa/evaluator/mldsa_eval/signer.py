"""ML-DSA-44 signatures in the challenge's felt encoding, from dilithium-py's FIPS 204 signer.

The evaluator signs with dilithium-py (github.com/GiacomoPope/dilithium-py, MIT) at the version
its image pins, and checks every signature with the reference (mldsa44.py) and with dilithium-py's
own verifier before use, so neither can disagree silently with the other.

`z_bound` above GAMMA1 - BETA signs with a looser bound on z and nothing else changed: the
signature passes every other check, so a correct verifier must reject it for its norm alone.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Callable

from . import mldsa44 as M


@dataclass(frozen=True)
class Key:
    public_key: bytes
    secret_key: bytes


@dataclass(frozen=True)
class Signed:
    message: int
    public_key: list[int]
    signature: list[int]
    max_z: int  # the largest |z| coefficient
    hints: int


class MlDsaSigner:
    """dilithium-py's ML_DSA_44, imported when the signer is made (it is in the image, not the gate)."""

    def __init__(self) -> None:
        from dilithium_py.ml_dsa import ML_DSA_44
        self._scheme = ML_DSA_44
        expected = {"d": M.D, "tau": M.TAU, "gamma_1": M.GAMMA1, "gamma_2": M.GAMMA2, "k": M.K, "l": M.L,
                    "eta": M.ETA, "omega": M.OMEGA, "beta": M.BETA}
        if any(getattr(self._scheme, name) != value for name, value in expected.items()):
            raise RuntimeError("dilithium-py's ML-DSA-44 parameters differ from the reference")

    def keygen(self) -> Key:
        public_key, secret_key = self._scheme.keygen()
        return Key(public_key, secret_key)

    def sign(self, key: Key, message: int, z_bound: int = M.GAMMA1 - M.BETA,
             accept: Callable[[Signed], bool] = lambda signed: True, max_tries: int = 2_000) -> Signed:
        """A signature on the felt `message` (its 32 big-endian bytes, empty context) that `accept`
        takes, z within `z_bound`."""
        if not 0 <= message < M.FELT_PRIME:
            raise ValueError("message must be a felt")
        m_prime = bytes([0, 0]) + M.message_bytes(message)
        for _ in range(max_tries):
            sig = self._sign_internal(key.secret_key, m_prime, os.urandom(32), z_bound)
            z = M.z_coefficients(sig)
            signed = Signed(message, M.pack_felts(key.public_key), M.pack_felts(sig), max(abs(x) for x in z),
                            M.hint_count(sig))
            if accept(signed):
                self._check(key, signed, sig)
                return signed
        raise RuntimeError("no signature met the condition")

    def _check(self, key: Key, signed: Signed, sig: bytes) -> None:
        within = signed.max_z < M.GAMMA1 - M.BETA
        reference = M.verify_felts(signed.message, signed.public_key, signed.signature)
        loose = M.verify_felts(signed.message, signed.public_key, signed.signature, norm_bound=M.GAMMA1 + 1)
        theirs = self._scheme.verify(key.public_key, M.message_bytes(signed.message), sig)
        if reference.valid != within or not loose.valid or theirs != reference.valid:
            raise RuntimeError("the reference, dilithium-py and the sampler disagree about a signature")

    def _sign_internal(self, sk: bytes, m_prime: bytes, rnd: bytes, z_bound: int) -> bytes:
        """dilithium-py's ML_DSA._sign_internal (Algorithm 7) with z's bound a parameter."""
        s = self._scheme
        rho, k, tr, s1, s2, t0 = s._unpack_sk(sk)
        s1_hat, s2_hat, t0_hat = s1.to_ntt(), s2.to_ntt(), t0.to_ntt()
        a_hat = s._expand_matrix_from_seed(rho)
        mu = s._h(tr + m_prime, 64)
        rho_prime = s._h(k + rnd + mu, 64)
        kappa, alpha = 0, s.gamma_2 << 1
        while True:
            y = s._expand_mask_vector(rho_prime, kappa)
            w = (a_hat @ y.to_ntt()).from_ntt()
            kappa += s.l
            w1 = w.high_bits(alpha)
            c_tilde = s._h(mu + w1.bit_pack_w(s.gamma_2), s.c_tilde_bytes)
            c_hat = s.R.sample_in_ball(c_tilde, s.tau).to_ntt()
            z = y + s1_hat.scale(c_hat).from_ntt()
            if z.check_norm_bound(z_bound):
                continue
            c_s2 = s2_hat.scale(c_hat).from_ntt()
            if (w - c_s2).low_bits(alpha).check_norm_bound(s.gamma_2 - s.beta):
                continue
            c_t0 = t0_hat.scale(c_hat).from_ntt()
            if c_t0.check_norm_bound(s.gamma_2):
                continue
            h = (-c_t0).make_hint(w - c_s2 + c_t0, alpha)
            if h.sum_hint() > s.omega:
                continue
            return s._pack_sig(c_tilde, z, h)

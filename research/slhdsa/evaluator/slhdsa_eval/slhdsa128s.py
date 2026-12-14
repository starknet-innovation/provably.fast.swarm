"""SLH-DSA-SHAKE-128s (NIST FIPS 205, category 1), the reference the SLH-DSA evaluator judges against.

Written from FIPS 205 alone, algorithm by algorithm (numbers in the comments). It agrees with every
SLH-DSA-SHAKE-128s case of NIST's ACVP vectors kept in tests/data: key generation, signing and
verification, over both the internal and the pure interface. `verify` is SLH-DSA.Verify (Algorithm 24,
the pure variant) over bytes; `verify_felts` is the same check over the Starknet encoding the
challenge's Cairo verifier takes:

- the message is the transaction hash, a felt, as 32 big-endian bytes, signed with the empty context
  string, so M' = 0x00 || 0x00 || M;
- the public key (32 bytes: PK.seed || PK.root) and the signature (7,856 bytes) are packed 31 bytes
  per felt, little-endian within each felt, the last felt holding the remainder: 2 and 254 felts. A
  felt with any bit set above its bytes is malformed, so every key and signature has one encoding.

Signing is here too, for the evaluator's own keys and signatures; the challenge scores verification.
"""
from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass

N = 16                     # security parameter, in bytes
H = 63                     # hypertree height
D = 7                      # hypertree layers
HP = H // D                # h' = 9, the height of one XMSS tree
A = 12                     # FORS tree height
K = 14                     # FORS trees
LG_W = 4
W = 1 << LG_W              # 16
M = 30                     # message digest, in bytes
LEN1 = 8 * N // LG_W       # 32
LEN2 = 3                   # floor(log2(LEN1 * (W - 1)) / LG_W) + 1
LEN = LEN1 + LEN2          # 35
MD_BYTES = -(-K * A // 8)              # 21
TREE_BYTES = -(-(H - HP) // 8)         # 7
LEAF_BYTES = -(-H // (8 * D))          # 2
PK_BYTES = 2 * N
SK_BYTES = 4 * N
XMSS_BYTES = (LEN + HP) * N
FORS_BYTES = K * (1 + A) * N
SIG_BYTES = N + FORS_BYTES + D * XMSS_BYTES   # 7,856
FELT_BYTES = 31
PK_FELTS = -(-PK_BYTES // FELT_BYTES)         # 2
SIG_FELTS = -(-SIG_BYTES // FELT_BYTES)       # 254
FELT_PRIME = 2**251 + 17 * 2**192 + 1

# Address types (FIPS 205, Section 4.2, Table 1).
WOTS_HASH, WOTS_PK, TREE, FORS_TREE, FORS_ROOTS, WOTS_PRF, FORS_PRF = range(7)


class Adrs:
    """A 32-byte address (Section 4.2): layer, tree address, type, then three type-dependent words,
    all big-endian."""

    __slots__ = ("b",)

    def __init__(self, raw: bytes | bytearray | None = None):
        self.b = bytearray(raw) if raw is not None else bytearray(32)

    def copy(self) -> "Adrs":
        return Adrs(self.b)

    def set_layer(self, x: int) -> None:
        self.b[0:4] = x.to_bytes(4, "big")

    def set_tree(self, x: int) -> None:
        self.b[4:16] = x.to_bytes(12, "big")

    def set_type_and_clear(self, y: int) -> None:
        self.b[16:20] = y.to_bytes(4, "big")
        self.b[20:32] = bytes(12)

    def set_keypair(self, i: int) -> None:
        self.b[20:24] = i.to_bytes(4, "big")

    def keypair(self) -> int:
        return int.from_bytes(self.b[20:24], "big")

    def set_chain(self, i: int) -> None:
        self.b[24:28] = i.to_bytes(4, "big")

    set_tree_height = set_chain

    def set_hash(self, i: int) -> None:
        self.b[28:32] = i.to_bytes(4, "big")

    set_tree_index = set_hash

    def tree_index(self) -> int:
        return int.from_bytes(self.b[28:32], "big")


# The SHAKE instantiation (Section 11.1): F, H and T_l are one function of their inputs.
def _shake(data: bytes, n: int) -> bytes:
    return hashlib.shake_256(data).digest(n)


def thash(pk_seed: bytes, adrs: Adrs, msg: bytes) -> bytes:
    """F, H and T_l: SHAKE256(PK.seed || ADRS || M, 8n)."""
    return _shake(pk_seed + adrs.b + msg, N)


def prf(pk_seed: bytes, sk_seed: bytes, adrs: Adrs) -> bytes:
    return _shake(pk_seed + adrs.b + sk_seed, N)


def prf_msg(sk_prf: bytes, opt_rand: bytes, msg: bytes) -> bytes:
    return _shake(sk_prf + opt_rand + msg, N)


def h_msg(r: bytes, pk_seed: bytes, pk_root: bytes, msg: bytes) -> bytes:
    return _shake(r + pk_seed + pk_root + msg, M)


def base_2b(x: bytes, b: int, out_len: int) -> list[int]:
    """Algorithm 4: the first out_len b-bit integers of x, most significant bits first."""
    index = bits = total = 0
    out = []
    for _ in range(out_len):
        while bits < b:
            total = (total << 8) + x[index]
            index += 1
            bits += 8
        bits -= b
        out.append((total >> bits) % (1 << b))
    return out


_steps = 0  # WOTS+ chain steps since verify_work reset it


def chain(x: bytes, i: int, s: int, pk_seed: bytes, adrs: Adrs) -> bytes:
    """Algorithm 5: s steps of F from step i."""
    global _steps
    _steps += s
    for j in range(i, i + s):
        adrs.set_hash(j)
        x = thash(pk_seed, adrs, x)
    return x


def wots_digits(m: bytes) -> list[int]:
    """The message's base-w digits and their checksum (Algorithms 7 and 8, lines 1 to 7)."""
    msg = base_2b(m, LG_W, LEN1)
    csum = sum(W - 1 - digit for digit in msg) << ((8 - (LEN2 * LG_W) % 8) % 8)
    return msg + base_2b(csum.to_bytes(-(-LEN2 * LG_W // 8), "big"), LG_W, LEN2)


def _wots_sk(sk_seed: bytes, pk_seed: bytes, adrs: Adrs, i: int) -> bytes:
    sk_adrs = adrs.copy()
    sk_adrs.set_type_and_clear(WOTS_PRF)
    sk_adrs.set_keypair(adrs.keypair())
    sk_adrs.set_chain(i)
    return prf(pk_seed, sk_seed, sk_adrs)


def _wots_compress(parts: list[bytes], pk_seed: bytes, adrs: Adrs) -> bytes:
    pk_adrs = adrs.copy()
    pk_adrs.set_type_and_clear(WOTS_PK)
    pk_adrs.set_keypair(adrs.keypair())
    return thash(pk_seed, pk_adrs, b"".join(parts))


def wots_pkgen(sk_seed: bytes, pk_seed: bytes, adrs: Adrs) -> bytes:
    """Algorithm 6."""
    tmp = []
    for i in range(LEN):
        sk = _wots_sk(sk_seed, pk_seed, adrs, i)
        adrs.set_chain(i)
        tmp.append(chain(sk, 0, W - 1, pk_seed, adrs))
    return _wots_compress(tmp, pk_seed, adrs)


def wots_sign(m: bytes, sk_seed: bytes, pk_seed: bytes, adrs: Adrs) -> bytes:
    """Algorithm 7."""
    sig = []
    for i, digit in enumerate(wots_digits(m)):
        sk = _wots_sk(sk_seed, pk_seed, adrs, i)
        adrs.set_chain(i)
        sig.append(chain(sk, 0, digit, pk_seed, adrs))
    return b"".join(sig)


def wots_pk_from_sig(sig: bytes, m: bytes, pk_seed: bytes, adrs: Adrs) -> bytes:
    """Algorithm 8."""
    tmp = []
    for i, digit in enumerate(wots_digits(m)):
        adrs.set_chain(i)
        tmp.append(chain(sig[i * N:(i + 1) * N], digit, W - 1 - digit, pk_seed, adrs))
    return _wots_compress(tmp, pk_seed, adrs)


def xmss_node(sk_seed: bytes, i: int, z: int, pk_seed: bytes, adrs: Adrs) -> bytes:
    """Algorithm 9: node i at height z of the XMSS tree at adrs's layer and tree address."""
    if z == 0:
        adrs.set_type_and_clear(WOTS_HASH)
        adrs.set_keypair(i)
        return wots_pkgen(sk_seed, pk_seed, adrs)
    left = xmss_node(sk_seed, 2 * i, z - 1, pk_seed, adrs)
    right = xmss_node(sk_seed, 2 * i + 1, z - 1, pk_seed, adrs)
    adrs.set_type_and_clear(TREE)
    adrs.set_tree_height(z)
    adrs.set_tree_index(i)
    return thash(pk_seed, adrs, left + right)


def xmss_sign(m: bytes, sk_seed: bytes, idx: int, pk_seed: bytes, adrs: Adrs) -> bytes:
    """Algorithm 10."""
    auth = b"".join(xmss_node(sk_seed, (idx >> j) ^ 1, j, pk_seed, adrs) for j in range(HP))
    adrs.set_type_and_clear(WOTS_HASH)
    adrs.set_keypair(idx)
    return wots_sign(m, sk_seed, pk_seed, adrs) + auth


def _climb(node: bytes, index: int, auth: bytes, height_of_leaf: int, levels: int, pk_seed: bytes, adrs: Adrs) -> bytes:
    """The Merkle climb shared by Algorithms 11 and 17: one H per level, the node on the left when its
    index is even."""
    for j in range(levels):
        adrs.set_tree_height(height_of_leaf + j + 1)
        sibling = auth[j * N:(j + 1) * N]
        if (index >> j) % 2 == 0:
            adrs.set_tree_index(adrs.tree_index() // 2)
            node = thash(pk_seed, adrs, node + sibling)
        else:
            adrs.set_tree_index((adrs.tree_index() - 1) // 2)
            node = thash(pk_seed, adrs, sibling + node)
    return node


def xmss_pk_from_sig(idx: int, sig_xmss: bytes, m: bytes, pk_seed: bytes, adrs: Adrs) -> bytes:
    """Algorithm 11."""
    adrs.set_type_and_clear(WOTS_HASH)
    adrs.set_keypair(idx)
    node = wots_pk_from_sig(sig_xmss[:LEN * N], m, pk_seed, adrs)
    adrs.set_type_and_clear(TREE)
    adrs.set_tree_index(idx)
    return _climb(node, idx, sig_xmss[LEN * N:], 0, HP, pk_seed, adrs)


def ht_sign(m: bytes, sk_seed: bytes, pk_seed: bytes, idx_tree: int, idx_leaf: int) -> bytes:
    """Algorithm 12."""
    adrs = Adrs()
    adrs.set_tree(idx_tree)
    sig_tmp = xmss_sign(m, sk_seed, idx_leaf, pk_seed, adrs)
    sig_ht = sig_tmp
    root = xmss_pk_from_sig(idx_leaf, sig_tmp, m, pk_seed, adrs)
    for j in range(1, D):
        idx_leaf = idx_tree % (1 << HP)
        idx_tree >>= HP
        adrs.set_layer(j)
        adrs.set_tree(idx_tree)
        sig_tmp = xmss_sign(root, sk_seed, idx_leaf, pk_seed, adrs)
        sig_ht += sig_tmp
        if j < D - 1:
            root = xmss_pk_from_sig(idx_leaf, sig_tmp, root, pk_seed, adrs)
    return sig_ht


def ht_verify(m: bytes, sig_ht: bytes, pk_seed: bytes, idx_tree: int, idx_leaf: int, pk_root: bytes) -> bool:
    """Algorithm 13."""
    adrs = Adrs()
    adrs.set_tree(idx_tree)
    node = xmss_pk_from_sig(idx_leaf, sig_ht[:XMSS_BYTES], m, pk_seed, adrs)
    for j in range(1, D):
        idx_leaf = idx_tree % (1 << HP)
        idx_tree >>= HP
        adrs.set_layer(j)
        adrs.set_tree(idx_tree)
        node = xmss_pk_from_sig(idx_leaf, sig_ht[j * XMSS_BYTES:(j + 1) * XMSS_BYTES], node, pk_seed, adrs)
    return node == pk_root


def fors_skgen(sk_seed: bytes, pk_seed: bytes, adrs: Adrs, idx: int) -> bytes:
    """Algorithm 14."""
    sk_adrs = adrs.copy()
    sk_adrs.set_type_and_clear(FORS_PRF)
    sk_adrs.set_keypair(adrs.keypair())
    sk_adrs.set_tree_index(idx)
    return prf(pk_seed, sk_seed, sk_adrs)


def fors_node(sk_seed: bytes, i: int, z: int, pk_seed: bytes, adrs: Adrs) -> bytes:
    """Algorithm 15."""
    if z == 0:
        sk = fors_skgen(sk_seed, pk_seed, adrs, i)
        adrs.set_tree_height(0)
        adrs.set_tree_index(i)
        return thash(pk_seed, adrs, sk)
    left = fors_node(sk_seed, 2 * i, z - 1, pk_seed, adrs)
    right = fors_node(sk_seed, 2 * i + 1, z - 1, pk_seed, adrs)
    adrs.set_tree_height(z)
    adrs.set_tree_index(i)
    return thash(pk_seed, adrs, left + right)


def fors_sign(md: bytes, sk_seed: bytes, pk_seed: bytes, adrs: Adrs) -> bytes:
    """Algorithm 16."""
    sig = b""
    for i, index in enumerate(base_2b(md, A, K)):
        sig += fors_skgen(sk_seed, pk_seed, adrs, (i << A) + index)
        sig += b"".join(fors_node(sk_seed, (i << (A - j)) + ((index >> j) ^ 1), j, pk_seed, adrs) for j in range(A))
    return sig


def fors_pk_from_sig(sig_fors: bytes, md: bytes, pk_seed: bytes, adrs: Adrs) -> bytes:
    """Algorithm 17."""
    roots = b""
    for i, index in enumerate(base_2b(md, A, K)):
        offset = i * (A + 1) * N
        adrs.set_tree_height(0)
        adrs.set_tree_index((i << A) + index)
        node = thash(pk_seed, adrs, sig_fors[offset:offset + N])
        roots += _climb(node, index, sig_fors[offset + N:offset + (A + 1) * N], 0, A, pk_seed, adrs)
    pk_adrs = adrs.copy()
    pk_adrs.set_type_and_clear(FORS_ROOTS)
    pk_adrs.set_keypair(adrs.keypair())
    return thash(pk_seed, pk_adrs, roots)


def keygen_internal(sk_seed: bytes, sk_prf: bytes, pk_seed: bytes) -> tuple[bytes, bytes]:
    """Algorithm 18: (SK, PK) as bytes, SK = SK.seed || SK.prf || PK.seed || PK.root."""
    adrs = Adrs()
    adrs.set_layer(D - 1)
    pk_root = xmss_node(sk_seed, 0, HP, pk_seed, adrs)
    return sk_seed + sk_prf + pk_seed + pk_root, pk_seed + pk_root


def keygen() -> tuple[bytes, bytes]:
    """Algorithm 21, from the operating system's randomness."""
    return keygen_internal(os.urandom(N), os.urandom(N), os.urandom(N))


def _split_digest(digest: bytes) -> tuple[bytes, int, int]:
    """Algorithms 19 and 20, lines 6 to 9: the FORS message, the tree and the leaf index."""
    md = digest[:MD_BYTES]
    idx_tree = int.from_bytes(digest[MD_BYTES:MD_BYTES + TREE_BYTES], "big") % (1 << (H - HP))
    idx_leaf = int.from_bytes(digest[MD_BYTES + TREE_BYTES:MD_BYTES + TREE_BYTES + LEAF_BYTES], "big") % (1 << HP)
    return md, idx_tree, idx_leaf


def sign_internal(m: bytes, sk: bytes, addrnd: bytes | None) -> bytes:
    """Algorithm 19; addrnd None is the deterministic variant (opt_rand = PK.seed)."""
    sk_seed, sk_prf, pk_seed, pk_root = sk[:N], sk[N:2 * N], sk[2 * N:3 * N], sk[3 * N:]
    r = prf_msg(sk_prf, pk_seed if addrnd is None else addrnd, m)
    md, idx_tree, idx_leaf = _split_digest(h_msg(r, pk_seed, pk_root, m))
    adrs = Adrs()
    adrs.set_tree(idx_tree)
    adrs.set_type_and_clear(FORS_TREE)
    adrs.set_keypair(idx_leaf)
    sig_fors = fors_sign(md, sk_seed, pk_seed, adrs)
    pk_fors = fors_pk_from_sig(sig_fors, md, pk_seed, adrs)
    return r + sig_fors + ht_sign(pk_fors, sk_seed, pk_seed, idx_tree, idx_leaf)


def verify_internal(m: bytes, sig: bytes, pk: bytes) -> bool:
    """Algorithm 20."""
    if len(sig) != SIG_BYTES or len(pk) != PK_BYTES:
        return False
    pk_seed, pk_root = pk[:N], pk[N:]
    r, sig_fors, sig_ht = sig[:N], sig[N:N + FORS_BYTES], sig[N + FORS_BYTES:]
    md, idx_tree, idx_leaf = _split_digest(h_msg(r, pk_seed, pk_root, m))
    adrs = Adrs()
    adrs.set_tree(idx_tree)
    adrs.set_type_and_clear(FORS_TREE)
    adrs.set_keypair(idx_leaf)
    pk_fors = fors_pk_from_sig(sig_fors, md, pk_seed, adrs)
    return ht_verify(pk_fors, sig_ht, pk_seed, idx_tree, idx_leaf, pk_root)


def message_prime(m: bytes, ctx: bytes = b"") -> bytes:
    """Algorithms 22 and 24, the pure variant: M' = 0x00 || |ctx| || ctx || M."""
    return bytes([0, len(ctx)]) + ctx + m


def sign(m: bytes, sk: bytes, ctx: bytes = b"", addrnd: bytes | None = None, deterministic: bool = False) -> bytes:
    """Algorithm 22 (pure): fresh randomness unless deterministic or addrnd is given."""
    if len(ctx) > 255:
        raise ValueError("context longer than 255 bytes")
    if addrnd is None and not deterministic:
        addrnd = os.urandom(N)
    return sign_internal(message_prime(m, ctx), sk, addrnd)


def verify(m: bytes, sig: bytes, pk: bytes, ctx: bytes = b"") -> bool:
    """Algorithm 24 (pure)."""
    return len(ctx) <= 255 and verify_internal(message_prime(m, ctx), sig, pk)


def pack_felts(data: bytes) -> list[int]:
    """Bytes, 31 to a felt, little-endian within each felt; the last felt takes the rest."""
    return [int.from_bytes(data[i:i + FELT_BYTES], "little") for i in range(0, len(data), FELT_BYTES)]


def unpack_felts(felts: list[int], total: int) -> bytes | None:
    """The inverse of pack_felts, or None when a felt is out of range or has bits above its bytes."""
    if len(felts) != -(-total // FELT_BYTES):
        return None
    out = bytearray()
    for index, felt in enumerate(felts):
        size = min(FELT_BYTES, total - FELT_BYTES * index)
        if not isinstance(felt, int) or not 0 <= felt < 1 << (8 * size):
            return None
        out += felt.to_bytes(size, "little")
    return bytes(out)


def message_bytes(message_hash: int) -> bytes:
    """The signed message: the felt as 32 big-endian bytes."""
    return message_hash.to_bytes(32, "big")


@dataclass(frozen=True)
class Verdict:
    valid: bool
    reason: str


def verify_felts(message_hash: int, public_key: list[int], signature: list[int]) -> Verdict:
    """The challenge's check over felts: what the Cairo verifier must answer. The reason is VALID,
    MESSAGE_NOT_A_FELT, MALFORMED_ENCODING or ROOT_MISMATCH."""
    if not isinstance(message_hash, int) or not 0 <= message_hash < FELT_PRIME:
        return Verdict(False, "MESSAGE_NOT_A_FELT")
    pk = unpack_felts(public_key, PK_BYTES)
    sig = unpack_felts(signature, SIG_BYTES)
    if pk is None or sig is None:
        return Verdict(False, "MALFORMED_ENCODING")
    if verify_internal(message_prime(message_bytes(message_hash)), sig, pk):
        return Verdict(True, "VALID")
    return Verdict(False, "ROOT_MISMATCH")


def verify_work(message_hash: int, public_key: list[int], signature: list[int]) -> int | None:
    """The WOTS+ chain steps an exact FIPS 205 verification of the input takes, valid or not, or
    None when the input does not decode. Every other hash of a verification is fixed by the
    parameters, so this is the work an input can ask of a verifier: an honest signature averages
    about 267 steps a layer, and the most a layer can take is 510."""
    global _steps
    _steps = 0
    if verify_felts(message_hash, public_key, signature).reason in ("MESSAGE_NOT_A_FELT", "MALFORMED_ENCODING"):
        return None
    return _steps

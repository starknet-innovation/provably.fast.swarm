//! SLH-DSA verification (FIPS 205, Algorithm 20) and the parameters of SLH-DSA-SHAKE-128s.

use crate::address::{Adrs, FORS_TREE};
use crate::shake::shake256;
use crate::{fors, xmss};

pub const N: u32 = 16;
pub const H: u32 = 63;
pub const D: u32 = 7;
pub const HP: u32 = 9;
pub const A: u32 = 12;
pub const K: u32 = 14;
pub const M: u32 = 30;
pub const PK_BYTES: u32 = 32;
pub const SIG_BYTES: u32 = 7856;
const MD_BYTES: u32 = 21;
const TREE_BYTES: u32 = 7;
const LEAF_BYTES: u32 = 2;

pub fn pow2(n: u32) -> u64 {
    let mut out: u64 = 1;
    let mut k = 0;
    while k != n {
        out *= 2;
        k += 1;
    }
    out
}

/// Algorithm 4: the first `out_len` integers of `b` bits each in `x`, most significant bits first.
pub fn base_2b(x: Span<u8>, b: u32, out_len: u32) -> Array<u32> {
    let mut out: Array<u32> = array![];
    let mut index = 0;
    let mut bits: u32 = 0;
    let mut total: u64 = 0;
    let mut produced = 0;
    while produced != out_len {
        while bits < b {
            total = total * 256 + (*x.at(index)).into();
            index += 1;
            bits += 8;
        }
        bits -= b;
        let unread = pow2(bits);
        out.append((total / unread).try_into().unwrap());
        total = total % unread;
        produced += 1;
    }
    out
}

fn be_int(bytes: Span<u8>) -> u64 {
    let mut value: u64 = 0;
    for byte in bytes {
        value = value * 256 + (*byte).into();
    }
    value
}

/// Algorithm 20: slh_verify_internal over M' (the message with its prefix).
pub fn verify_internal(m: Span<u8>, sig: Span<u8>, pk: Span<u8>) -> bool {
    if sig.len() != SIG_BYTES || pk.len() != PK_BYTES {
        return false;
    }
    let pk_seed = pk.slice(0, N);
    let pk_root = pk.slice(N, N);
    // H_msg(R, PK.seed, PK.root, M') = SHAKE256(R || PK.seed || PK.root || M', 8m).
    let mut input: Array<u8> = array![];
    for byte in sig.slice(0, N) {
        input.append(*byte);
    }
    for byte in pk {
        input.append(*byte);
    }
    for byte in m {
        input.append(*byte);
    }
    let digest = shake256(input.span(), M);
    let digest = digest.span();
    let md = digest.slice(0, MD_BYTES);
    let idx_tree = be_int(digest.slice(MD_BYTES, TREE_BYTES)) % pow2(H - HP);
    let idx_leaf: u32 = (be_int(digest.slice(MD_BYTES + TREE_BYTES, LEAF_BYTES)) % pow2(HP))
        .try_into()
        .unwrap();
    let adrs = Adrs { layer: 0, tree: idx_tree, kind: FORS_TREE, word1: idx_leaf, word2: 0, word3: 0 };
    let pk_fors = fors::pk_from_sig(sig.slice(N, fors::FORS_BYTES), md, pk_seed, adrs);
    xmss::ht_verify(
        pk_fors.span(),
        sig.slice(N + fors::FORS_BYTES, D * xmss::XMSS_BYTES),
        pk_seed,
        idx_tree,
        idx_leaf,
        pk_root,
    )
}

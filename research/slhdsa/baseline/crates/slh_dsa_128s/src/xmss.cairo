//! XMSS and the hypertree (FIPS 205, Sections 6 and 7), the verifying side.

use crate::address::{Adrs, TREE, WOTS_HASH, thash, with_type};
use crate::verify::{D, HP, N};
use crate::wots;

pub const XMSS_BYTES: u32 = (wots::LEN + HP) * N;

/// The Merkle climb of Algorithms 11 and 17: one H per level, the node on the left when its index at
/// that level is even. adrs carries the starting tree index.
pub fn climb(
    leaf: Array<u8>, index: u32, auth: Span<u8>, levels: u32, pk_seed: Span<u8>, ref adrs: Adrs,
) -> Array<u8> {
    let mut node = leaf;
    let mut idx = index;
    let mut j = 0;
    while j != levels {
        adrs.word2 = j + 1;
        let sibling = auth.slice(j * N, N);
        let mut pair: Array<u8> = array![];
        if idx % 2 == 0 {
            adrs.word3 = adrs.word3 / 2;
            for byte in node.span() {
                pair.append(*byte);
            }
            for byte in sibling {
                pair.append(*byte);
            }
        } else {
            adrs.word3 = (adrs.word3 - 1) / 2;
            for byte in sibling {
                pair.append(*byte);
            }
            for byte in node.span() {
                pair.append(*byte);
            }
        }
        node = thash(pk_seed, @adrs, pair.span());
        idx /= 2;
        j += 1;
    }
    node
}

/// Algorithm 11: the root that an XMSS signature implies for the message m.
pub fn pk_from_sig(idx: u32, sig_xmss: Span<u8>, m: Span<u8>, pk_seed: Span<u8>, adrs: Adrs) -> Array<u8> {
    let mut wots_adrs = with_type(adrs, WOTS_HASH);
    wots_adrs.word1 = idx;
    let node = wots::pk_from_sig(sig_xmss.slice(0, wots::LEN * N), m, pk_seed, wots_adrs);
    let mut tree_adrs = with_type(adrs, TREE);
    tree_adrs.word3 = idx;
    climb(node, idx, sig_xmss.slice(wots::LEN * N, HP * N), HP, pk_seed, ref tree_adrs)
}

/// Algorithm 13: whether the hypertree signature leads from m to PK.root.
pub fn ht_verify(
    m: Span<u8>, sig_ht: Span<u8>, pk_seed: Span<u8>, idx_tree: u64, idx_leaf: u32, pk_root: Span<u8>,
) -> bool {
    let mut adrs = Adrs { layer: 0, tree: idx_tree, kind: WOTS_HASH, word1: 0, word2: 0, word3: 0 };
    let mut node = pk_from_sig(idx_leaf, sig_ht.slice(0, XMSS_BYTES), m, pk_seed, adrs);
    let mut tree = idx_tree;
    let mut j = 1;
    while j != D {
        let leaf: u32 = (tree % 512).try_into().unwrap();
        tree = tree / 512;
        adrs.layer = j;
        adrs.tree = tree;
        node = pk_from_sig(leaf, sig_ht.slice(j * XMSS_BYTES, XMSS_BYTES), node.span(), pk_seed, adrs);
        j += 1;
    }
    node.span() == pk_root
}

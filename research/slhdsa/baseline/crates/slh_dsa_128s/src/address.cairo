//! Addresses (FIPS 205, Section 4.2): 32 bytes of layer, tree address, type and three type-dependent
//! words, all big-endian. The tree address is 12 bytes; SLH-DSA-128s uses its low 54 bits.

use crate::shake::shake256;

pub const WOTS_HASH: u32 = 0;
pub const WOTS_PK: u32 = 1;
pub const TREE: u32 = 2;
pub const FORS_TREE: u32 = 3;
pub const FORS_ROOTS: u32 = 4;

/// `word1` is the key pair address, `word2` the chain address or tree height, `word3` the hash address
/// or tree index.
#[derive(Copy, Drop)]
pub struct Adrs {
    pub layer: u32,
    pub tree: u64,
    pub kind: u32,
    pub word1: u32,
    pub word2: u32,
    pub word3: u32,
}

/// ADRS.setTypeAndClear: the same layer and tree, a new type and the three words zero.
pub fn with_type(adrs: Adrs, kind: u32) -> Adrs {
    Adrs { layer: adrs.layer, tree: adrs.tree, kind, word1: 0, word2: 0, word3: 0 }
}

fn push_be(ref out: Array<u8>, value: u64, count: u32) {
    let mut shift: u64 = 1;
    let mut k = 1;
    while k != count {
        shift *= 256;
        k += 1;
    }
    let mut rest = value;
    let mut i = 0;
    while i != count {
        let byte = rest / shift;
        out.append(byte.try_into().unwrap());
        rest -= byte * shift;
        if i != count - 1 {
            shift /= 256;
        }
        i += 1;
    }
}

/// The address's 32 bytes.
pub fn append_address(ref out: Array<u8>, adrs: @Adrs) {
    push_be(ref out, (*adrs.layer).into(), 4);
    push_be(ref out, 0, 4);
    push_be(ref out, *adrs.tree, 8);
    push_be(ref out, (*adrs.kind).into(), 4);
    push_be(ref out, (*adrs.word1).into(), 4);
    push_be(ref out, (*adrs.word2).into(), 4);
    push_be(ref out, (*adrs.word3).into(), 4);
}

/// F, H and T_l of the SHAKE parameter sets: SHAKE256(PK.seed || ADRS || M, 128).
pub fn thash(pk_seed: Span<u8>, adrs: @Adrs, msg: Span<u8>) -> Array<u8> {
    let mut input: Array<u8> = array![];
    for byte in pk_seed {
        input.append(*byte);
    }
    append_address(ref input, adrs);
    for byte in msg {
        input.append(*byte);
    }
    shake256(input.span(), 16)
}

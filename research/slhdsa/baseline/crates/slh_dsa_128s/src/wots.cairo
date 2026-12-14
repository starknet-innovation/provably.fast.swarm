//! WOTS+ (FIPS 205, Section 5), the verifying side: from a signature's chain values to a public key.

use crate::address::{Adrs, WOTS_PK, thash, with_type};
use crate::verify::{N, base_2b};

pub const LEN1: u32 = 32;
pub const LEN2: u32 = 3;
pub const LEN: u32 = 35;
const W: u32 = 16;

/// The message's base-16 digits and their checksum (Algorithm 8, lines 1 to 7).
pub fn digits(m: Span<u8>) -> Array<u32> {
    let mut msg = base_2b(m, 4, LEN1);
    let mut csum: u32 = 0;
    for digit in msg.span() {
        csum += W - 1 - *digit;
    }
    // Shifted left by (8 - (LEN2 * lg_w) % 8) % 8 = 4 bits, as two big-endian bytes: its first 3 digits.
    let shifted = csum * 16;
    let bytes: Array<u8> = array![(shifted / 256).try_into().unwrap(), (shifted % 256).try_into().unwrap()];
    for digit in base_2b(bytes.span(), 4, LEN2) {
        msg.append(digit);
    }
    msg
}

/// Algorithm 5: s steps of F from step i, at adrs's chain address.
fn chain(x: Span<u8>, i: u32, s: u32, pk_seed: Span<u8>, ref adrs: Adrs) -> Array<u8> {
    let mut tmp: Array<u8> = array![];
    for byte in x {
        tmp.append(*byte);
    }
    let mut j = i;
    while j != i + s {
        adrs.word3 = j;
        tmp = thash(pk_seed, @adrs, tmp.span());
        j += 1;
    }
    tmp
}

/// Algorithm 8: the WOTS+ public key that a signature implies for the message m.
pub fn pk_from_sig(sig: Span<u8>, m: Span<u8>, pk_seed: Span<u8>, adrs: Adrs) -> Array<u8> {
    let digits = digits(m);
    let mut tops: Array<u8> = array![];
    let mut chain_adrs = adrs;
    let mut i = 0;
    while i != LEN {
        chain_adrs.word2 = i;
        let digit = *digits.at(i);
        let top = chain(sig.slice(i * N, N), digit, W - 1 - digit, pk_seed, ref chain_adrs);
        for byte in top {
            tops.append(byte);
        }
        i += 1;
    }
    let mut pk_adrs = with_type(adrs, WOTS_PK);
    pk_adrs.word1 = adrs.word1;
    thash(pk_seed, @pk_adrs, tops.span())
}

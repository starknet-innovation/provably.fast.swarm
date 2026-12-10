//! The account's path. What a verification computes from the public key alone (tr, the expanded
//! matrix A_hat and t1_hat) is worked out once, in parts small enough for a transaction each, and
//! stored by the account (MlDsa87Account); each transaction is then checked from it.
//!
//! Part 0 is tr (3 felts of up to 31 bytes) and t1_hat (8 polynomials); part 1 + r is A_hat's row
//! r (7 polynomials). A polynomial is 26 felts, ten coefficients of 24 bits to a felt and six in
//! the last. The account stores at most 256 felts of a part, and each part's transaction must fit
//! Starknet's execution limit.

use crate::encoding::{bytes_to_felts, felts_to_bytes, message_prime};
use crate::sampling::expand_a_row;
use crate::verify::{PK_BYTES, SIG_BYTES, t1_hat, tr, verify_with};

/// How many parts the account stores: one setup transaction each.
pub const PARTS: u32 = 9;
const TR_FELTS: u32 = 3;
const POLY_FELTS: u32 = 26;
const CACHE_FELTS: u32 = 3 + 8 * 26 + 56 * 26;
const B24: NonZero<u128> = 0x1000000;
const B120: NonZero<u128> = 0x1000000000000000000000000000000;

/// Part `index` of the key's work, or None for a malformed key or an index past the last part.
pub fn part(public_key: Span<felt252>, index: u32) -> Option<Array<felt252>> {
    let pk = felts_to_bytes(public_key, PK_BYTES)?;
    let mut out: Array<felt252> = array![];
    if index == 0 {
        out.append_span(bytes_to_felts(tr(pk.span()).span()).span());
        for poly in t1_hat(pk.span()) {
            pack(poly, ref out);
        }
    } else if index < PARTS {
        for poly in expand_a_row(pk.span().slice(0, 32), (index - 1).try_into().unwrap()) {
            pack(poly, ref out);
        }
    } else {
        return None;
    }
    Some(out)
}

/// The transaction's check: `cache` is every part in order.
pub fn verify_cached(message_hash: felt252, cache: Span<felt252>, signature: Span<felt252>) -> bool {
    if cache.len() != CACHE_FELTS {
        return false;
    }
    let sig = match felts_to_bytes(signature, SIG_BYTES) {
        Some(bytes) => bytes,
        None => { return false; },
    };
    let tr = match felts_to_bytes(cache.slice(0, TR_FELTS), 64) {
        Some(bytes) => bytes,
        None => { return false; },
    };
    let t1_hat = unpack_polys(cache.slice(TR_FELTS, 8 * POLY_FELTS));
    let a_hat = unpack_polys(cache.slice(TR_FELTS + 8 * POLY_FELTS, 56 * POLY_FELTS));
    verify_with(tr.span(), a_hat.span(), t1_hat.span(), message_prime(message_hash).span(), sig.span())
}

/// A polynomial's 256 coefficients (< 2^24) as 26 felts, the first coefficient lowest.
fn pack(poly: Span<felt252>, ref out: Array<felt252>) {
    let mut acc: felt252 = 0;
    let mut scale: felt252 = 1;
    let mut n: u32 = 0;
    for c in poly {
        acc += *c * scale;
        scale *= 0x1000000;
        n += 1;
        if n == 10 {
            out.append(acc);
            acc = 0;
            scale = 1;
            n = 0;
        }
    }
    out.append(acc);
}

fn unpack_polys(felts: Span<felt252>) -> Array<Span<felt252>> {
    let mut out: Array<Span<felt252>> = array![];
    let mut rest = felts;
    while !rest.is_empty() {
        out.append(unpack(rest.slice(0, POLY_FELTS)).span());
        rest = rest.slice(POLY_FELTS, rest.len() - POLY_FELTS);
    }
    out
}

/// The inverse of `pack`: five coefficients in each felt's low 120 bits and five above, six in the
/// last felt.
fn unpack(felts: Span<felt252>) -> Array<felt252> {
    let mut out: Array<felt252> = array![];
    for felt in felts {
        let v: u256 = (*felt).into();
        let (top, low) = DivRem::div_rem(v.low, B120);
        five(low, ref out);
        five(v.high * 0x100 + top, ref out);
    }
    let all = out.span();
    let mut poly: Array<felt252> = array![];
    poly.append_span(all.slice(0, 256));
    poly
}

#[inline(always)]
fn five(x: u128, ref out: Array<felt252>) {
    let (x, c) = DivRem::div_rem(x, B24);
    out.append(c.into());
    let (x, c) = DivRem::div_rem(x, B24);
    out.append(c.into());
    let (x, c) = DivRem::div_rem(x, B24);
    out.append(c.into());
    let (x, c) = DivRem::div_rem(x, B24);
    out.append(c.into());
    out.append(x.into());
}

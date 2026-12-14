//! A public key's own work, done once: tr and the expanded matrix A-hat depend only on the key, so
//! an account can compute them when it is deployed, store them, and check each signature from them.
use corelib_imports::bounded_int::{downcast, upcast};
use crate::packing::hint_valid;
use crate::sampling::C24;
use crate::verify::{m_lanes, verify_core};

pub const TR_FELTS: u32 = 8;
pub const A_FELTS: u32 = 410;

/// tr (eight 64-bit lanes) and A-hat (ten 24-bit coefficients to a felt) for a well-formed key.
pub fn precompute(pk: Span<felt252>) -> Option<(Array<felt252>, Array<felt252>)> {
    let lanes = crate::packing::pk_lanes(pk)?;
    let (tr, a0, a1) = crate::x2::tr_a01(lanes.span());
    let mut a_hat: Array<Span<C24>> = array![a0, a1];
    crate::x2::expand_a_from(upcast(*lanes.at(0)), upcast(*lanes.at(1)), upcast(*lanes.at(2)), upcast(*lanes.at(3)), 1, ref a_hat);
    let mut tr_felts: Array<felt252> = array![];
    for lane in tr {
        tr_felts.append(lane.into());
    }
    Some((tr_felts, pack_a(a_hat.span())))
}

/// verify_felts with tr and A-hat taken from precompute(pk) instead of recomputed.
pub fn verify_cached(mh: felt252, pk: Span<felt252>, sig: Span<felt252>, tr: Span<felt252>, a_packed: Span<felt252>) -> bool {
    if sig.len() != 79 || tr.len() != TR_FELTS || a_packed.len() != A_FELTS {
        return false;
    }
    let z = match crate::zread::z_from_felts_typed(sig) {
        Some(z) => z,
        None => { return false; },
    };
    let f0: u256 = (*sig.at(0)).into();
    if f0.high >= 0x1000000000000000000000000000000 {
        return false;
    }
    let f1: u256 = (*sig.at(1)).into();
    let (_, b31) = DivRem::div_rem(f1.low, 256_u128.try_into().unwrap());
    let ctv = u256 { low: f0.low, high: f0.high + b31 * 0x1000000000000000000000000000000 };
    let tail = match crate::packing::hint_bytes(sig) {
        Some(b) => b,
        None => { return false; },
    };
    let hint = tail.span();
    let lanes = match crate::packing::pk_lanes(pk) {
        Some(l) => l,
        None => { return false; },
    };
    if !hint_valid(hint) {
        return false;
    }
    let mut tr_lanes: Array<u128> = array![];
    for t in tr {
        tr_lanes.append((*t).try_into().unwrap());
    }
    let a_hat = unpack_a(a_packed);
    let n64: NonZero<u128> = 0x10000000000000000_u128.try_into().unwrap();
    let (c1, c0) = DivRem::div_rem(ctv.low, n64);
    let (c3, c2) = DivRem::div_rem(ctv.high, n64);
    let (muw, offs) = crate::x2::mu_ball(tr_lanes.span(), m_lanes(mh), [c0, c1, c2, c3]);
    let f = crate::packing::slices_from_lanes(lanes.span());
    verify_core(hint, z.span(), a_hat.span(), f.span(), muw, ctv, offs.span())
}

fn pack_a(a_hat: Span<Span<C24>>) -> Array<felt252> {
    let mut out: Array<felt252> = array![];
    let mut acc: felt252 = 0;
    let mut scale: felt252 = 1;
    let mut n: u32 = 0;
    for row in a_hat {
        for c in *row {
            let v: felt252 = upcast(*c);
            acc += v * scale;
            scale *= 0x1000000;
            n += 1;
            if n == 10 {
                out.append(acc);
                acc = 0;
                scale = 1;
                n = 0;
            }
        }
    }
    if n != 0 {
        out.append(acc);
    }
    out
}

fn unpack_a(packed: Span<felt252>) -> Array<Span<C24>> {
    let mut flat: Array<C24> = array![];
    for f in packed {
        // 240 bits: the low 120 hold five coefficients, the next 120 the other five.
        let v: u256 = (*f).into();
        let (top, low) = DivRem::div_rem(v.low, B120);
        five(low, ref flat);
        five(v.high * 0x100 + top, ref flat);
    }
    let all = flat.span();
    let mut rows: Array<Span<C24>> = array![];
    let mut i = 0;
    while i != 16 {
        rows.append(all.slice(256 * i, 256));
        i += 1;
    }
    rows
}

const B120: NonZero<u128> = 0x1000000000000000000000000000000;
const B24: NonZero<u128> = 0x1000000;

#[inline(always)]
fn five(x: u128, ref out: Array<C24>) {
    let (x, c) = DivRem::div_rem(x, B24);
    out.append(downcast(c).unwrap());
    let (x, c) = DivRem::div_rem(x, B24);
    out.append(downcast(c).unwrap());
    let (x, c) = DivRem::div_rem(x, B24);
    out.append(downcast(c).unwrap());
    let (x, c) = DivRem::div_rem(x, B24);
    out.append(downcast(c).unwrap());
    out.append(downcast(x).unwrap());
}

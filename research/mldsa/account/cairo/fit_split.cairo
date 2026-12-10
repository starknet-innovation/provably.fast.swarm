//! The record's gas split: the work that depends only on the public key (tr and ExpandA, done
//! once by MlDsa44CachedAccount) against the whole verification.
use corelib_imports::bounded_int::upcast;
use crate::sampling::C24;
use crate::verify::verify_felts;

const MSG: felt252 = 'BENCH_MSG';

// @BENCH_INPUTS@

#[test]
fn fit_empty() {
    let pk = public_key();
    let sig = signature();
    assert!(pk.len() == 43 && sig.len() == 79);
}

#[test]
fn fit_full() {
    let pk = public_key();
    let sig = signature();
    assert!(verify_felts(pk.span(), sig.span(), MSG));
}

#[test]
fn fit_key() {
    // The part of verify_felts that depends only on the key: its lanes, tr with A-hat's first two
    // polynomials, the other fourteen, and t1's slices.
    let pk = public_key();
    let sig = signature();
    assert!(sig.len() == 79);
    let lanes = crate::packing::pk_lanes(pk.span()).unwrap();
    let (tr, a0, a1) = crate::x2::tr_a01(lanes.span());
    let mut a_hat: Array<Span<C24>> = array![a0, a1];
    crate::x2::expand_a_from(upcast(*lanes.at(0)), upcast(*lanes.at(1)), upcast(*lanes.at(2)), upcast(*lanes.at(3)), 1, ref a_hat);
    let f = crate::packing::slices_from_lanes(lanes.span());
    assert!(tr.len() == 8 && a_hat.len() == 16 && f.len() == 640);
}

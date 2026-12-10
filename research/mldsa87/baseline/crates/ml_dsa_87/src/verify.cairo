//! ML-DSA-87 verification over bytes (FIPS 204, Algorithm 8), from scratch or from the work that
//! depends only on the public key (tr, A_hat and t1_hat), which an account does once
//! (cache.cairo).

use crate::keccak::shake256;
use crate::ntt::{intt, ntt, row};
use crate::packing::{hint_valid, t1_scaled, use_hints, w1_encode, z_unpack};
use crate::sampling::{expand_a, sample_in_ball};

pub const PK_BYTES: u32 = 2592;
pub const SIG_BYTES: u32 = 4627;
pub const C_TILDE_BYTES: u32 = 64;
const T1_BYTES: u32 = 320;
const Z_BYTES: u32 = 640;
const HINT_AT: u32 = 4544; // 64 + 7 * 640
const OMEGA: u32 = 75;

/// tr = H(pk, 64) (Algorithm 8, step 6).
pub fn tr(pk: Span<u8>) -> Array<u8> {
    shake256(pk, 64)
}

/// NTT(t1[i] * 2^d) for each of the key's 8 rows.
pub fn t1_hat(pk: Span<u8>) -> Array<Span<felt252>> {
    let mut out: Array<Span<felt252>> = array![];
    let mut i = 0;
    while i != 8 {
        out.append(ntt(t1_scaled(pk.slice(32 + T1_BYTES * i, T1_BYTES)).span()).span());
        i += 1;
    }
    out
}

/// ML-DSA.Verify_internal (Algorithm 8) on M', from scratch.
pub fn verify_internal(pk: Span<u8>, message_prime: Span<u8>, sig: Span<u8>) -> bool {
    if pk.len() != PK_BYTES {
        return false;
    }
    let tr = tr(pk);
    verify_with(tr.span(), expand_a(pk.slice(0, 32)).span(), t1_hat(pk).span(), message_prime, sig)
}

/// Algorithm 8 from mu = H(tr || M', 64) on, from scratch: FIPS 204's external-mu form.
pub fn verify_mu(pk: Span<u8>, mu: Span<u8>, sig: Span<u8>) -> bool {
    if pk.len() != PK_BYTES || mu.len() != 64 {
        return false;
    }
    check(expand_a(pk.slice(0, 32)).span(), t1_hat(pk).span(), mu, sig)
}

/// Algorithm 8 on M' from the key's work: tr, A_hat (56 polynomials, row by row) and t1_hat (8).
pub fn verify_with(
    tr: Span<u8>, a_hat: Span<Span<felt252>>, t1_hat: Span<Span<felt252>>, message_prime: Span<u8>,
    sig: Span<u8>,
) -> bool {
    let mut input: Array<u8> = array![];
    input.append_span(tr);
    input.append_span(message_prime);
    let mu = shake256(input.span(), 64);
    check(a_hat, t1_hat, mu.span(), sig)
}

/// The signature against mu. The checks that need no hashing (length, the hint, ||z||inf) come
/// first.
fn check(a_hat: Span<Span<felt252>>, t1_hat: Span<Span<felt252>>, mu: Span<u8>, sig: Span<u8>) -> bool {
    if sig.len() != SIG_BYTES {
        return false;
    }
    let hint = sig.slice(HINT_AT, OMEGA + 8);
    if !hint_valid(hint) {
        return false;
    }
    let mut z_hat: Array<Span<felt252>> = array![];
    let mut j = 0;
    while j != 7 {
        match z_unpack(sig.slice(C_TILDE_BYTES + Z_BYTES * j, Z_BYTES)) {
            Some(z) => z_hat.append(ntt(z.span()).span()),
            None => { break; },
        }
        j += 1;
    }
    if z_hat.len() != 7 {
        return false;
    }
    let z_hat = z_hat.span();
    let c_tilde = sig.slice(0, C_TILDE_BYTES);
    let c_hat = ntt(sample_in_ball(c_tilde).span());
    let mut h_input: Array<u8> = array![];
    h_input.append_span(mu);
    let mut first: u32 = 0;
    let mut i = 0;
    while i != 8 {
        let w_approx = intt(row(a_hat.slice(7 * i, 7), z_hat, c_hat.span(), *t1_hat.at(i)).span());
        let end: u32 = (*hint.at(OMEGA + i)).into();
        let w1 = use_hints(w_approx.span(), hint.slice(first, end - first));
        w1_encode(w1.span(), ref h_input);
        first = end;
        i += 1;
    }
    shake256(h_input.span(), C_TILDE_BYTES).span() == c_tilde
}

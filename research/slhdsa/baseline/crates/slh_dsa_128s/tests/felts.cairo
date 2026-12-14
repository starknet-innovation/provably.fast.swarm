//! The felt encoding: the fixture verifies, and every change to its message, its felts or their
//! count is refused, including the second encodings a bit above a felt's bytes would make.

use pqbench_interface::PqSignatureVerifier;
use pqbench_slh_dsa_128s::SlhDsa128sVerifier;
use pqbench_slh_dsa_128s::fixtures::bench::{msg, public_key, signature};

fn with(felts: Span<felt252>, index: u32, value: felt252) -> Array<felt252> {
    let mut out: Array<felt252> = array![];
    let mut i = 0;
    for felt in felts {
        out.append(if i == index {
            value
        } else {
            *felt
        });
        i += 1;
    }
    out
}

#[test]
fn fixture_verifies() {
    assert!(SlhDsa128sVerifier::verify(msg(), public_key().span(), signature().span()));
}

#[test]
fn other_message_fails() {
    assert!(!SlhDsa128sVerifier::verify(msg() + 1, public_key().span(), signature().span()));
}

#[test]
fn changed_signature_byte_fails() {
    let sig = signature();
    // R is the first 16 bytes; FORS starts at byte 16 and the hypertree at byte 2,928.
    for index in array![0_u32, 1, 94, 200, 253] {
        let bent = with(sig.span(), index, *sig.at(index) + 1);
        assert!(!SlhDsa128sVerifier::verify(msg(), public_key().span(), bent.span()));
    }
}

#[test]
fn changed_key_fails() {
    let pk = public_key();
    let bent = with(pk.span(), 0, *pk.at(0) + 1);
    assert!(!SlhDsa128sVerifier::verify(msg(), bent.span(), signature().span()));
}

#[test]
fn bits_above_a_felt_fail() {
    let sig = signature();
    // The last felt holds 13 bytes, a full felt 31: one bit above either is a second encoding.
    let last = with(sig.span(), 253, *sig.at(253) + 0x100000000000000000000000000);
    assert!(!SlhDsa128sVerifier::verify(msg(), public_key().span(), last.span()));
    let full = with(sig.span(), 0, *sig.at(0) + 0x100000000000000000000000000000000000000000000000000000000000000);
    assert!(!SlhDsa128sVerifier::verify(msg(), public_key().span(), full.span()));
    let pk = public_key();
    let key = with(pk.span(), 1, *pk.at(1) + 0x100);
    assert!(!SlhDsa128sVerifier::verify(msg(), key.span(), sig.span()));
}

#[test]
fn wrong_counts_fail() {
    let sig = signature();
    assert!(!SlhDsa128sVerifier::verify(msg(), public_key().span(), sig.span().slice(0, 253)));
    let mut longer = sig.clone();
    longer.append(0);
    assert!(!SlhDsa128sVerifier::verify(msg(), public_key().span(), longer.span()));
    assert!(!SlhDsa128sVerifier::verify(msg(), public_key().span().slice(0, 1), sig.span()));
}

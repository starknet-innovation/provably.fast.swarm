//! SLH-DSA-SHAKE-128s (NIST FIPS 205, category 1) signature verification for Starknet.
//!
//! `SlhDsa128sVerifier::verify` is SLH-DSA.Verify (FIPS 205, Algorithm 24), the pure variant with the
//! empty context, over the transaction hash:
//!
//! - the message is the felt as 32 big-endian bytes, so M' = 0x00 || 0x00 || M;
//! - the public key (32 bytes, PK.seed || PK.root) and the signature (7,856 bytes) are felts of 31
//!   little-endian bytes, the last felt holding the rest: 2 and 254 felts. A felt with a bit set above
//!   its bytes is malformed, so every key and signature has one encoding.
//!
//! The hash functions are SHAKE-256 through Starknet's Keccak syscall (`shake`). Checked against NIST's
//! ACVP vectors (tests/acvp.cairo) and against research/slhdsa/evaluator's reference.

pub mod address;
pub mod encoding;
pub mod fixtures;
pub mod fors;
pub mod shake;
pub mod verify;
pub mod wots;
pub mod xmss;
use pqbench_interface::PqSignatureVerifier;

pub const PUBKEY_FELTS: u32 = 2;
pub const SIG_FELTS: u32 = 254;

pub impl SlhDsa128sVerifier of PqSignatureVerifier {
    fn verify(message_hash: felt252, public_key: Span<felt252>, signature: Span<felt252>) -> bool {
        let pk = match encoding::felts_to_bytes(public_key, verify::PK_BYTES) {
            Some(bytes) => bytes,
            None => { return false; },
        };
        let sig = match encoding::felts_to_bytes(signature, verify::SIG_BYTES) {
            Some(bytes) => bytes,
            None => { return false; },
        };
        verify::verify_internal(encoding::message_prime(message_hash).span(), sig.span(), pk.span())
    }
}

//! ECDSA signature verification over P-256 (secp256r1, NIST FIPS 186-5) for Starknet.
//!
//! `verify::verify` checks a signature (r, s) on a digest under an affine public key (x, y),
//! each value a u256. It follows FIPS 186-5, Section 6.4.2: r and s must be in [1, n - 1], the
//! key must be a point of the curve (both coordinates below p, on the curve, not the point at
//! infinity), R = u1 G + u2 Q must not be the point at infinity, and x(R) mod n must equal r.
//! Both s and n - s verify: there is no low-s rule. The digest is used as it is (FIPS 186-5 takes
//! the leftmost 256 bits of the hash, n's length); hashing the message is the caller's.
//!
//! The curve arithmetic is Starknet's secp256r1 syscalls. Checked against Wycheproof's
//! ecdsa_secp256r1_sha256 vectors (tests/wycheproof.cairo) and research/p256/evaluator's
//! reference.

pub mod verify;

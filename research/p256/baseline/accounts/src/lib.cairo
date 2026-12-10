//! Starknet account contracts for the P-256 season.
//!
//! `p256` is the scored account: it stores a P-256 public key and validates each transaction's
//! signature over its hash with `p256_verify::verify`. `stark` is the same account with Starknet's
//! own Stark-curve ECDSA, the control research/p256/benchmark.json measures beside it. `interface`
//! and `execution` are the entrypoints and the transaction flow both share.

pub mod execution;
pub mod interface;
pub mod p256;
pub mod stark;

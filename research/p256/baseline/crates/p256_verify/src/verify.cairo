//! ECDSA verification (FIPS 186-5, Section 6.4.2) and the P-256 constants it needs (SP 800-186,
//! Section 3.2.1.3).

use core::math::{u256_inv_mod, u256_mul_mod_n};
use starknet::SyscallResultTrait;
use starknet::secp256_trait::{Secp256PointTrait, Secp256Trait};
use starknet::secp256r1::Secp256r1Point;

/// The field prime p = 2^256 - 2^224 + 2^192 + 2^96 - 1.
pub const P: u256 = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff;
/// The order n of the generator G.
pub const N: u256 = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551;

/// Whether (r, s) is a signature on `msg_hash` under the key (public_key_x, public_key_y).
pub fn verify(msg_hash: u256, public_key_x: u256, public_key_y: u256, r: u256, s: u256) -> bool {
    // Step 1: r and s are in [1, n - 1].
    if r == 0 || r >= N || s == 0 || s >= N {
        return false;
    }
    // The key is a point of the curve. The syscall refuses a point off the curve, fails on a
    // coordinate at or above p and reads (0, 0), which is not on the curve, as the point at
    // infinity, so those two are refused first.
    if public_key_x >= P || public_key_y >= P || (public_key_x == 0 && public_key_y == 0) {
        return false;
    }
    let Some(key) = Secp256Trait::<
        Secp256r1Point,
    >::secp256_ec_new_syscall(public_key_x, public_key_y)
        .unwrap_syscall() else {
        return false;
    };
    // Steps 3 to 5: e is the digest; w = s^-1, u1 = e w and u2 = r w, all mod n.
    let n: NonZero<u256> = N.try_into().unwrap();
    let w: u256 = u256_inv_mod(s, n).unwrap().into();
    let u1 = u256_mul_mod_n(msg_hash, w, n);
    let u2 = u256_mul_mod_n(r, w, n);
    // Step 6: R = u1 G + u2 Q. The syscalls give the point at infinity as (0, 0).
    let generator = Secp256Trait::<Secp256r1Point>::get_generator_point();
    let point = generator
        .mul(u1)
        .unwrap_syscall()
        .add(key.mul(u2).unwrap_syscall())
        .unwrap_syscall();
    let (x, y) = point.get_coordinates().unwrap_syscall();
    if x == 0 && y == 0 {
        return false;
    }
    // Steps 7 and 8: x(R) mod n == r. x is below p, which is below 2n, so x mod n is x or x - n.
    if x >= N {
        x - N == r
    } else {
        x == r
    }
}

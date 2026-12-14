//! The account entrypoints (SNIP-6 and the protocol's validation hooks) and their interface ids.

use starknet::account::Call;

/// SRC5 interface identifier used by Starknet account tooling for interface detection.
pub const ISRC5_ID: felt252 = 0x3f918d17e5ee77373b56385708f855659a07f75997f365cf87748628532a055;

/// SNIP-6 account interface identifier.
pub const ISRC6_ID: felt252 = 0x2ceccef7f994940b3962a6c67e0ba4fcd37df7d131417c604f91e03caecc1cd;

/// Common account entrypoints for invoke, declare, signature checks, and SRC5 detection.
#[starknet::interface]
pub trait IAccount<TState> {
    /// Executes calls forwarded by the account after protocol validation succeeds.
    fn __execute__(self: @TState, calls: Array<Call>);

    /// Validates an invoke transaction using the current transaction hash and signature.
    fn __validate__(self: @TState, calls: Array<Call>) -> felt252;

    /// Validates a declare transaction using the current transaction hash and signature.
    fn __validate_declare__(self: @TState, class_hash: felt252) -> felt252;

    /// Verifies a signature for an arbitrary hash with the account's key.
    fn is_valid_signature(self: @TState, hash: felt252, signature: Array<felt252>) -> felt252;

    /// Reports support for SRC5 and SNIP-6 account interfaces.
    fn supports_interface(self: @TState, interface_id: felt252) -> bool;
}

/// Deploy-account validation for accounts whose constructor key is an array of felts.
#[starknet::interface]
pub trait IDeployable<TState> {
    /// Validates a deploy-account transaction.
    fn __validate_deploy__(
        self: @TState,
        class_hash: felt252,
        contract_address_salt: felt252,
        public_key: Array<felt252>,
    ) -> felt252;
}

/// Public-key reader.
#[starknet::interface]
pub trait IPublicKey<TState> {
    /// Returns the public key felts the account verifies with.
    fn get_public_key(self: @TState) -> Array<felt252>;
}

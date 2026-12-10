//! Stark-curve ECDSA account contract, the control beside `P256Account`.
//!
//! The same account with Starknet's own signature: the constructor stores the 1-felt public key
//! and `__validate__` checks the transaction's 2-felt signature [r, s] on its hash with
//! `core::ecdsa::check_ecdsa_signature`. research/p256/benchmark.json measures both accounts'
//! `__validate__` the same way.

use core::ecdsa::check_ecdsa_signature;

/// What the account answers for a transaction hash, its stored key and a signature.
pub fn verify_felts(hash: felt252, public_key: Span<felt252>, signature: Span<felt252>) -> bool {
    if public_key.len() != 1 || signature.len() != 2 {
        return false;
    }
    check_ecdsa_signature(hash, *public_key[0], *signature[0], *signature[1])
}

#[starknet::contract(account)]
pub mod StarkAccount {
    use starknet::account::Call;
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};
    use crate::execution;
    use crate::interface::{IAccount, IDeployable, IPublicKey};

    #[storage]
    struct Storage {
        public_key: felt252,
    }

    /// Stores the 1-felt Stark-curve public key the account validates with.
    #[constructor]
    fn constructor(ref self: ContractState, public_key: Array<felt252>) {
        assert(public_key.len() == 1, 'Stark key is 1 felt');
        self.public_key.write(*public_key[0]);
    }

    fn read_public_key(self: @ContractState) -> Array<felt252> {
        array![self.public_key.read()]
    }

    fn check(self: @ContractState, hash: felt252, signature: Span<felt252>) -> bool {
        super::verify_felts(hash, read_public_key(self).span(), signature)
    }

    fn validate(self: @ContractState) -> felt252 {
        let tx_info = starknet::get_tx_info().unbox();
        execution::assert_valid_signature(check(self, tx_info.transaction_hash, tx_info.signature))
    }

    #[abi(embed_v0)]
    impl AccountImpl of IAccount<ContractState> {
        fn __execute__(self: @ContractState, calls: Array<Call>) {
            execution::assert_protocol_caller();
            execution::assert_valid_tx_version();
            execution::execute_calls(calls.span());
        }

        fn __validate__(self: @ContractState, calls: Array<Call>) -> felt252 {
            let _ = calls;
            validate(self)
        }

        fn __validate_declare__(self: @ContractState, class_hash: felt252) -> felt252 {
            let _ = class_hash;
            validate(self)
        }

        fn is_valid_signature(
            self: @ContractState, hash: felt252, signature: Array<felt252>,
        ) -> felt252 {
            execution::signature_result(check(self, hash, signature.span()))
        }

        fn supports_interface(self: @ContractState, interface_id: felt252) -> bool {
            execution::supports_account_interface(interface_id)
        }
    }

    #[abi(embed_v0)]
    impl DeployableImpl of IDeployable<ContractState> {
        fn __validate_deploy__(
            self: @ContractState,
            class_hash: felt252,
            contract_address_salt: felt252,
            public_key: Array<felt252>,
        ) -> felt252 {
            let _ = class_hash;
            let _ = contract_address_salt;
            let _ = public_key;
            validate(self)
        }
    }

    #[abi(embed_v0)]
    impl PublicKeyImpl of IPublicKey<ContractState> {
        fn get_public_key(self: @ContractState) -> Array<felt252> {
            read_public_key(self)
        }
    }
}

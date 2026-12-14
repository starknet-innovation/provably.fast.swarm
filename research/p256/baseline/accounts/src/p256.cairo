//! P-256 (secp256r1) account contract.
//!
//! The constructor stores the public key, 4 felts [x.low, x.high, y.low, y.high]. `__validate__`
//! checks the transaction's 4-felt signature [r.low, r.high, s.low, s.high] on its hash with
//! `p256_verify::verify::verify`, the hash used as the digest as it is, as Argent's Secp256r1
//! signer does. Each felt holds 128 bits: a key or a signature with a felt at or above 2^128, or
//! not 4 felts long, is refused before the verifier sees it, so every key and signature has one
//! encoding.

/// What the account answers for a transaction hash, its stored key and a signature: the check
/// `__validate__` and `is_valid_signature` make, callable without deploying an account.
pub fn verify_felts(hash: felt252, public_key: Span<felt252>, signature: Span<felt252>) -> bool {
    let Some((x, y)) = pair(public_key) else {
        return false;
    };
    let Some((r, s)) = pair(signature) else {
        return false;
    };
    let digest: u256 = hash.into();
    p256_verify::verify::verify(digest, x, y, r, s)
}

/// Two u256 from 4 felts of 128 bits each, low before high, or None.
fn pair(felts: Span<felt252>) -> Option<(u256, u256)> {
    if felts.len() != 4 {
        return None;
    }
    Some((word(*felts[0], *felts[1])?, word(*felts[2], *felts[3])?))
}

fn word(low: felt252, high: felt252) -> Option<u256> {
    Some(u256 { low: low.try_into()?, high: high.try_into()? })
}

#[starknet::contract(account)]
pub mod P256Account {
    use starknet::account::Call;
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};
    use crate::execution;
    use crate::interface::{IAccount, IDeployable, IPublicKey};

    #[storage]
    struct Storage {
        x_low: felt252,
        x_high: felt252,
        y_low: felt252,
        y_high: felt252,
    }

    /// Stores the 4-felt P-256 public key the account validates with.
    #[constructor]
    fn constructor(ref self: ContractState, public_key: Array<felt252>) {
        assert(public_key.len() == 4, 'P-256 key is 4 felts');
        self.x_low.write(*public_key[0]);
        self.x_high.write(*public_key[1]);
        self.y_low.write(*public_key[2]);
        self.y_high.write(*public_key[3]);
    }

    fn read_public_key(self: @ContractState) -> Array<felt252> {
        array![self.x_low.read(), self.x_high.read(), self.y_low.read(), self.y_high.read()]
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

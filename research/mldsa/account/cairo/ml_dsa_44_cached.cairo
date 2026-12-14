//! ML-DSA-44 account that computes its key's tr and A-hat once, in the constructor, and checks
//! each signature from them, so the work that depends only on the key is not repeated per transaction.
#[starknet::contract(account)]
pub mod MlDsa44CachedAccount {
    use pqbench_ml_dsa_44::cache;
    use starknet::account::Call;
    use starknet::storage::{MutableVecTrait, StoragePointerReadAccess, Vec, VecTrait};
    use starknet::storage_access::{storage_address_from_base_and_offset, storage_base_address_const};
    use starknet::syscalls::{storage_read_syscall, storage_write_syscall};
    use starknet::SyscallResultTrait;
    use crate::utils::execution;
    use crate::utils::interface::IPqAccount;

    #[storage]
    struct Storage {
        public_key: Vec<felt252>,
    }

    // tr in slots 0..8 and A-hat in 8..418, at two fixed bases.
    fn slot(i: u32) -> starknet::StorageAddress {
        if i < 256 {
            storage_address_from_base_and_offset(storage_base_address_const::<0x5ca1ab1e0000>(), i.try_into().unwrap())
        } else {
            storage_address_from_base_and_offset(storage_base_address_const::<0x5ca1ab1e1000>(), (i - 256).try_into().unwrap())
        }
    }

    #[constructor]
    fn constructor(ref self: ContractState, public_key: Array<felt252>) {
        let (tr, a) = cache::precompute(public_key.span()).expect('malformed public key');
        for felt in public_key {
            self.public_key.push(felt);
        }
        let mut i = 0;
        for felt in tr {
            storage_write_syscall(0, slot(i), felt).unwrap_syscall();
            i += 1;
        }
        for felt in a {
            storage_write_syscall(0, slot(i), felt).unwrap_syscall();
            i += 1;
        }
    }

    fn check(self: @ContractState, hash: felt252, signature: Span<felt252>) -> bool {
        let mut pk = array![];
        let len = self.public_key.len();
        let mut i = 0;
        while i != len {
            pk.append(self.public_key.at(i).read());
            i += 1;
        }
        let mut tr = array![];
        let mut a = array![];
        let mut i = 0;
        while i != cache::TR_FELTS {
            tr.append(storage_read_syscall(0, slot(i)).unwrap_syscall());
            i += 1;
        }
        while i != cache::TR_FELTS + cache::A_FELTS {
            a.append(storage_read_syscall(0, slot(i)).unwrap_syscall());
            i += 1;
        }
        cache::verify_cached(hash, pk.span(), signature, tr.span(), a.span())
    }

    fn validate(self: @ContractState) -> felt252 {
        let tx_info = starknet::get_tx_info().unbox();
        execution::assert_valid_signature(check(self, tx_info.transaction_hash, tx_info.signature))
    }

    #[abi(embed_v0)]
    impl AccountImpl of IPqAccount<ContractState> {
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

        fn is_valid_signature(self: @ContractState, hash: felt252, signature: Array<felt252>) -> felt252 {
            execution::signature_result(check(self, hash, signature.span()))
        }

        fn supports_interface(self: @ContractState, interface_id: felt252) -> bool {
            execution::supports_account_interface(interface_id)
        }
    }
}

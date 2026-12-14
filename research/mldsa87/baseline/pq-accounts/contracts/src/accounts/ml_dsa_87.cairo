//! ML-DSA-87 (FIPS 204, NIST level 5) account contract.
//!
//! The constructor stores the 84-felt public key. Before the first transaction, `fill_cache` runs
//! once per part of the key's work (`cache::PARTS` times, from any account: each part is a
//! function of the stored key) and stores it; `__validate__` then checks the 150-felt signature
//! over the transaction hash from those parts. Deploy it from an existing account (a factory or the
//! Universal Deployer): a DEPLOY_ACCOUNT transaction would need a signature check before any part
//! is stored.

#[starknet::interface]
pub trait IMlDsa87Cache<TState> {
    /// Computes and stores the next part of the key's work.
    fn fill_cache(ref self: TState);
    /// How many parts are stored, out of `cache::PARTS`.
    fn cache_filled(self: @TState) -> u32;
}

#[starknet::contract(account)]
pub mod MlDsa87Account {
    use pqbench_ml_dsa_87::cache;
    use starknet::account::Call;
    use starknet::storage::{
        Map, MutableVecTrait, StorageMapReadAccess, StorageMapWriteAccess, StoragePointerReadAccess,
        StoragePointerWriteAccess, Vec, VecTrait,
    };
    use starknet::storage_access::{storage_address_from_base_and_offset, storage_base_address_from_felt252};
    use starknet::syscalls::{storage_read_syscall, storage_write_syscall};
    use starknet::SyscallResultTrait;
    use crate::utils::execution;
    use crate::utils::interface::{IFeltArrayPublicKey, IPqAccount};

    /// Part p's felts live at offsets 0..len of the base CACHE_BASE + p * 2^16.
    const CACHE_BASE: felt252 = 0x6d6c64736138375f6361636865;
    /// A storage offset is a u8.
    const MAX_PART_FELTS: u32 = 256;

    #[storage]
    struct Storage {
        public_key: Vec<felt252>,
        filled: u32,
        part_len: Map<u32, u32>,
    }

    #[constructor]
    fn constructor(ref self: ContractState, public_key: Array<felt252>) {
        assert(public_key.len() == pqbench_ml_dsa_87::PK_FELTS, 'ML-DSA-87 key is 84 felts');
        for felt in public_key {
            self.public_key.push(felt);
        }
    }

    fn slot(part: u32, offset: u32) -> starknet::StorageAddress {
        storage_address_from_base_and_offset(
            storage_base_address_from_felt252(CACHE_BASE + part.into() * 0x10000), offset.try_into().unwrap(),
        )
    }

    fn read_public_key(self: @ContractState) -> Array<felt252> {
        let mut public_key = array![];
        let len = self.public_key.len();
        let mut i = 0;
        while i != len {
            public_key.append(self.public_key.at(i).read());
            i += 1;
        }
        public_key
    }

    /// Every stored part in order: what `cache::verify_cached` reads.
    fn read_cache(self: @ContractState) -> Array<felt252> {
        assert(self.filled.read() == cache::PARTS, 'fill_cache first');
        let mut out = array![];
        let mut part = 0;
        while part != cache::PARTS {
            let len = self.part_len.read(part);
            let mut offset = 0;
            while offset != len {
                out.append(storage_read_syscall(0, slot(part, offset)).unwrap_syscall());
                offset += 1;
            }
            part += 1;
        }
        out
    }

    fn check(self: @ContractState, hash: felt252, signature: Span<felt252>) -> bool {
        cache::verify_cached(hash, read_cache(self).span(), signature)
    }

    fn validate(self: @ContractState) -> felt252 {
        let tx_info = starknet::get_tx_info().unbox();
        execution::assert_valid_signature(check(self, tx_info.transaction_hash, tx_info.signature))
    }

    #[abi(embed_v0)]
    impl CacheImpl of super::IMlDsa87Cache<ContractState> {
        fn fill_cache(ref self: ContractState) {
            let part = self.filled.read();
            assert(part != cache::PARTS, 'cache is full');
            let felts = cache::part(read_public_key(@self).span(), part).expect('malformed public key');
            assert(felts.len() <= MAX_PART_FELTS, 'part too large');
            let mut offset = 0;
            for felt in felts.span() {
                storage_write_syscall(0, slot(part, offset), *felt).unwrap_syscall();
                offset += 1;
            }
            self.part_len.write(part, felts.len());
            self.filled.write(part + 1);
        }

        fn cache_filled(self: @ContractState) -> u32 {
            self.filled.read()
        }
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

    #[abi(embed_v0)]
    impl PublicKeyImpl of IFeltArrayPublicKey<ContractState> {
        fn get_public_key(self: @ContractState) -> Array<felt252> {
            read_public_key(self)
        }
    }
}

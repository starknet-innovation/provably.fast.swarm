//! SLH-DSA-SHAKE-128s account contract.
//!
//! This account stores the 2-felt public key (PK.seed || PK.root) and validates a 254-felt signature
//! over the transaction hash with SLH-DSA.Verify (FIPS 205), the pure variant with the empty context,
//! so any standards-compliant SLH-DSA signer produces valid signatures. One verification takes about
//! 2,170 SHAKE-256 calls, over Starknet's validation limit at today's Keccak price, so for now this
//! check belongs where execution pays for it, as an account's recovery key.

#[starknet::contract(account)]
pub mod SlhDsa128sAccount {
    use pqbench_slh_dsa_128s::SlhDsa128sVerifier;
    use crate::utils::account::PqAccountComponent;

    component!(path: PqAccountComponent, storage: account, event: AccountEvent);

    #[abi(embed_v0)]
    impl AccountImpl =
        PqAccountComponent::AccountImpl<ContractState, SlhDsa128sVerifier>;
    #[abi(embed_v0)]
    impl DeployableImpl =
        PqAccountComponent::DeployableImpl<ContractState, SlhDsa128sVerifier>;
    #[abi(embed_v0)]
    impl PublicKeyImpl = PqAccountComponent::PublicKeyImpl<ContractState>;

    impl InternalImpl = PqAccountComponent::InternalImpl<ContractState>;

    #[storage]
    struct Storage {
        #[substorage(v0)]
        account: PqAccountComponent::Storage,
    }

    #[event]
    #[derive(Drop, starknet::Event)]
    enum Event {
        #[flat]
        AccountEvent: PqAccountComponent::Event,
    }

    /// Initializes the account with the SLH-DSA public key used for validation.
    #[constructor]
    fn constructor(ref self: ContractState, public_key: Array<felt252>) {
        self.account.initializer(public_key);
    }
}

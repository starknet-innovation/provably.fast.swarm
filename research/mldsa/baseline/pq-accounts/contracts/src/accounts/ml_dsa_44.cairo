//! ML-DSA-44 (FIPS 204) account contract.
//!
//! This account stores the 43-felt public key (FIPS 204's 1,312-byte encoding, 31 bytes per
//! felt) and validates a 79-felt signature (the 2,420-byte encoding) over the transaction hash,
//! signed as its 32 big-endian bytes with the empty context string, so any FIPS 204 signer
//! produces valid signatures.

#[starknet::contract(account)]
pub mod MlDsa44Account {
    use pqbench_ml_dsa_44::MlDsa44Verifier;
    use crate::utils::account::PqAccountComponent;

    component!(path: PqAccountComponent, storage: account, event: AccountEvent);

    #[abi(embed_v0)]
    impl AccountImpl =
        PqAccountComponent::AccountImpl<ContractState, MlDsa44Verifier>;
    #[abi(embed_v0)]
    impl DeployableImpl =
        PqAccountComponent::DeployableImpl<ContractState, MlDsa44Verifier>;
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

    /// Initializes the account with the ML-DSA-44 public key used for validation.
    #[constructor]
    fn constructor(ref self: ContractState, public_key: Array<felt252>) {
        self.account.initializer(public_key);
    }
}

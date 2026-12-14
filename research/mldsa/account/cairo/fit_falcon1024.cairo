use pq_accounts::utils::interface::{IPqAccountDispatcher, IPqAccountDispatcherTrait};
use pqbench_falcon_1024::Falcon1024Verifier;
use pqbench_falcon_1024::fixtures::shake::{msg, public_key, signature};
use pqbench_interface::PqSignatureVerifier;
use snforge_std::{ContractClassTrait, DeclareResultTrait, declare, start_cheat_signature, start_cheat_transaction_hash};

fn deploy() -> IPqAccountDispatcher {
    let class = declare("Falcon1024Account").unwrap().contract_class();
    let mut calldata = array![];
    public_key().serialize(ref calldata);
    let (address, _) = class.deploy(@calldata).unwrap();
    IPqAccountDispatcher { contract_address: address }
}

#[test]
fn falcon1024_inputs() {
    assert!(public_key().len() > 0 && signature().len() > 0 && msg() != 0);
}

#[test]
fn falcon1024_verify() {
    assert!(Falcon1024Verifier::verify(msg(), public_key().span(), signature().span()));
}

#[test]
fn falcon1024_account_deploy() {
    let _account = deploy();
    assert!(signature().len() > 0 && msg() != 0);
}

#[test]
fn falcon1024_account_validate() {
    let account = deploy();
    start_cheat_transaction_hash(account.contract_address, msg());
    start_cheat_signature(account.contract_address, signature().span());
    assert!(account.__validate__(array![]) == starknet::VALIDATED);
}

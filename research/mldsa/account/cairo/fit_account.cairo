use pq_accounts::utils::interface::{IPqAccountDispatcher, IPqAccountDispatcherTrait};
use snforge_std::{ContractClassTrait, DeclareResultTrait, declare, start_cheat_signature, start_cheat_transaction_hash};

const MSG: felt252 = 'BENCH_MSG';

// @BENCH_INPUTS@

fn deploy(name: ByteArray) -> IPqAccountDispatcher {
    let class = declare(name).unwrap().contract_class();
    let mut calldata = array![];
    public_key().serialize(ref calldata);
    let (address, _) = class.deploy(@calldata).unwrap();
    IPqAccountDispatcher { contract_address: address }
}

fn validate(account: IPqAccountDispatcher, signature: Array<felt252>) {
    start_cheat_transaction_hash(account.contract_address, MSG);
    start_cheat_signature(account.contract_address, signature.span());
    assert!(account.__validate__(array![]) == starknet::VALIDATED);
}

#[test]
fn account_plain_deploy() {
    let _account = deploy("MlDsa44Account");
    assert!(signature().len() == 79);
}

#[test]
fn account_plain_validate() {
    validate(deploy("MlDsa44Account"), signature());
}

#[test]
fn account_cached_deploy() {
    let _account = deploy("MlDsa44CachedAccount");
    assert!(signature().len() == 79);
}

#[test]
fn account_cached_validate() {
    validate(deploy("MlDsa44CachedAccount"), signature());
}

#[test]
fn account_cached_rejects_tampered() {
    let account = deploy("MlDsa44CachedAccount");
    let mut sig = signature();
    let mut tampered: Array<felt252> = array![];
    let mut i = 0;
    for f in sig.span() {
        tampered.append(if i == 5 { *f + 1 } else { *f });
        i += 1;
    }
    sig = tampered;
    assert!(account.is_valid_signature(MSG, sig) == 0);
    assert!(account.is_valid_signature(MSG + 1, signature()) == 0);
    assert!(account.is_valid_signature(MSG, signature()) == starknet::VALIDATED);
}

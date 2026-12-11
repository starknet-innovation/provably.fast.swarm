"""The evaluator's own Cairo tests, generated into the account package (pq-accounts/contracts/tests).

The candidate's crate is an ordinary dependency there, so its `#[cfg(test)]` code is never compiled
into what is measured. Three kinds of test:

- a held-out signature is a pair, score_<case> and base_<case>: both deploy an ML-DSA-87 account
  for its key, run every setup transaction and set up the transaction; only score_ calls
  `__validate__`, so the difference between the two is what the transaction's validation costs;
- setup_<key> runs the setup on its own (its L2 gas minus none_<key>'s is what setting up an
  account costs) and, like every test that sets an account up, fails when one setup transaction
  uses more than SETUP_GAS_LIMIT;
- a check, ok_<case> or no_<case>, runs in the same deployed account `__validate__` context (via
  `ready` / `try_ready`) so a verifier cannot distinguish check cases from scored held-out
  transactions; ok_<case> must return `starknet::VALIDATED` and no_<case> must refuse cleanly
  without returning `starknet::VALIDATED`.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

NAME = re.compile(r"^[a-z][a-z0-9_]{0,40}$")
SETUP_GAS_LIMIT = 900_000_000  # 90% of Starknet's 1B execution gas per transaction

CRATE = """use pqbench_ml_dsa_87::cache;

/// Every part of the key's work, as the account stores it, or None for a malformed key.
fn parts(public_key: Span<felt252>) -> Option<Array<felt252>> {
    let mut stored: Array<felt252> = array![];
    let mut index = 0;
    while index != cache::PARTS {
        stored.append_span(cache::part(public_key, index)?.span());
        index += 1;
    }
    Some(stored)
}

/// The account's answer for a key at the crate level: its parts, then the cached check. A
/// malformed key has no parts, so no account holds it.
fn verify(message_hash: felt252, public_key: Span<felt252>, signature: Span<felt252>) -> bool {
    match parts(public_key) {
        Some(stored) => cache::verify_cached(message_hash, stored.span(), signature),
        None => false,
    }
}
"""

ACCOUNT = f"""use core::testing::get_available_gas;
use pq_accounts::accounts::ml_dsa_87::{{
    IMlDsa87CacheDispatcher, IMlDsa87CacheDispatcherTrait, IMlDsa87CacheSafeDispatcher,
    IMlDsa87CacheSafeDispatcherTrait,
}};
use pq_accounts::utils::interface::{{
    IPqAccountDispatcher, IPqAccountDispatcherTrait, IPqAccountSafeDispatcher,
    IPqAccountSafeDispatcherTrait,
}};
use snforge_std::{{
    ContractClassTrait, DeclareResultTrait, declare, start_cheat_signature, start_cheat_transaction_hash,
}};
use starknet::ContractAddress;

const SETUP_GAS_LIMIT: u128 = {SETUP_GAS_LIMIT};

/// An ML-DSA-87 account for `public_key` with every part stored, each setup transaction within
/// the limit.
fn account(public_key: Array<felt252>) -> ContractAddress {{
    let class = declare("MlDsa87Account").unwrap().contract_class();
    let mut calldata = array![];
    public_key.serialize(ref calldata);
    let (address, _) = class.deploy(@calldata).unwrap();
    let setup = IMlDsa87CacheDispatcher {{ contract_address: address }};
    let mut index = 0;
    while index != cache::PARTS {{
        let before = get_available_gas();
        setup.fill_cache();
        assert!(before - get_available_gas() <= SETUP_GAS_LIMIT, "setup transaction over the limit");
        index += 1;
    }}
    address
}}

/// The account for `public_key`, about to validate `signature` on `message_hash`.
fn ready(public_key: Array<felt252>, message_hash: felt252, signature: Span<felt252>) -> IPqAccountDispatcher {{
    let address = account(public_key);
    start_cheat_transaction_hash(address, message_hash);
    start_cheat_signature(address, signature);
    IPqAccountDispatcher {{ contract_address: address }}
}}

/// Like `ready`, returning `Result::Ok(Option::None)` when the account refuses `public_key` at
/// deploy or `fill_cache`, and `Result::Err('setup over limit')` when any setup transaction exceeds
/// `SETUP_GAS_LIMIT`.
#[feature("safe_dispatcher")]
fn try_ready(
    public_key: Array<felt252>, message_hash: felt252, signature: Span<felt252>,
) -> Result<Option<IPqAccountSafeDispatcher>, felt252> {{
    let class = declare("MlDsa87Account").unwrap().contract_class();
    let mut calldata = array![];
    public_key.serialize(ref calldata);
    let (address, _) = match class.deploy(@calldata) {{
        Result::Ok(deployed) => deployed,
        Result::Err(_) => {{ return Result::Ok(Option::None); }},
    }};
    let setup = IMlDsa87CacheSafeDispatcher {{ contract_address: address }};
    let mut index = 0;
    while index != cache::PARTS {{
        let before = get_available_gas();
        match setup.fill_cache() {{
            Result::Ok(()) => {{
                if before - get_available_gas() > SETUP_GAS_LIMIT {{
                    return Result::Err('setup over limit');
                }}
            }},
            Result::Err(data) => {{
                if !data.is_empty() && *data.at(0) == 'malformed public key' {{
                    return Result::Ok(Option::None);
                }}
                panic(data);
            }},
        }}
        index += 1;
    }}
    start_cheat_transaction_hash(address, message_hash);
    start_cheat_signature(address, signature);
    Result::Ok(Option::Some(IPqAccountSafeDispatcher {{ contract_address: address }}))
}}
"""


@dataclass(frozen=True)
class Case:
    """One input: `expect` is True (must accept), False (must reject) or None (measure)."""
    name: str
    message: int
    public_key: tuple[int, ...]
    signature: tuple[int, ...]
    expect: bool | None


def felts(values: tuple[int, ...]) -> str:
    return ", ".join(hex(v) for v in values)


def _inputs(cases: list[Case]) -> tuple[list[str], dict[tuple[int, ...], str]]:
    """One function per distinct key and one per case's signature."""
    seen: set[str] = set()
    keys: dict[tuple[int, ...], str] = {}
    out: list[str] = []
    for case in cases:
        if not NAME.match(case.name) or case.name in seen:
            raise ValueError(f"bad or repeated case name {case.name!r}")
        seen.add(case.name)
        if case.public_key not in keys:
            keys[case.public_key] = f"pk_{len(keys)}"
            out += [f"fn {keys[case.public_key]}() -> Array<felt252> {{",
                    f"    array![{felts(case.public_key)}]", "}", ""]
        out += [f"fn sig_{case.name}() -> Array<felt252> {{", f"    array![{felts(case.signature)}]", "}", ""]
    return out, keys


def setup_keys(score: list[Case], checks: list[Case]) -> list[str]:
    """The key functions the held-out signatures use, in order: one setup_/none_ pair each."""
    _, keys = _inputs([*score, *checks])
    return list(dict.fromkeys(keys[case.public_key] for case in score))


def render(score: list[Case], checks: list[Case]) -> str:
    """score_/base_ pairs for the held-out signatures, setup_/none_ pairs for their keys, and
    ok_/no_ checks."""
    inputs, keys = _inputs([*score, *checks])
    out = [CRATE, ACCOUNT, *inputs]
    for case in score:
        pk, message = keys[case.public_key], hex(case.message)
        out += ["#[test]", f"fn score_{case.name}() {{", f"    let sig = sig_{case.name}();",
                f"    let account = ready({pk}(), {message}, sig.span());",
                "    assert!(account.__validate__(array![]) == starknet::VALIDATED);", "}", "",
                "#[test]", f"fn base_{case.name}() {{", f"    let sig = sig_{case.name}();",
                f"    let _account = ready({pk}(), {message}, sig.span());",
                "    assert!(sig.len() != 0);", "}", ""]
    for pk in setup_keys(score, checks):
        out += ["#[test]", f"fn setup_{pk}() {{", f"    let _address = account({pk}());", "}", "",
                "#[test]", f"fn none_{pk}() {{", f"    let pk = {pk}();", "    assert!(pk.len() != 0);", "}", ""]
    for case in checks:
        if case.expect is None:
            raise ValueError("checks need an expected verdict")
        pk, message = keys[case.public_key], hex(case.message)
        if case.expect:
            out += ["#[test]", f"fn ok_{case.name}() {{", f"    let sig = sig_{case.name}();",
                    f"    let account = ready({pk}(), {message}, sig.span());",
                    "    assert!(account.__validate__(array![]) == starknet::VALIDATED);", "}", ""]
        else:
            out += ["#[test]", '#[feature("safe_dispatcher")]', f"fn no_{case.name}() {{",
                    f"    let sig = sig_{case.name}();",
                    f"    match try_ready({pk}(), {message}, sig.span()) {{",
                    '        Result::Err(_) => panic!("setup transaction over the limit"),',
                    "        Result::Ok(Option::None) => {},",
                    "        Result::Ok(Option::Some(account)) => match account.__validate__(array![]) {",
                    "            Result::Ok(v) => assert!(v != starknet::VALIDATED),",
                    "            Result::Err(data) => assert!(!data.is_empty() && *data.at(0) == 'Account: invalid signature'),",
                    "        },",
                    "    }", "}", ""]
    return "\n".join(out)


def render_probe(case: Case) -> str:
    """Three tests for one input in the deployed account `__validate__` context: which of
    probe_true / probe_false passes is the verdict; the difference between that one and
    probe_base, which sets up the same account and transaction without calling `__validate__`, is
    what validation costs."""
    return "\n".join([
        CRATE,
        ACCOUNT,
        f"fn msg() -> felt252 {{\n    {hex(case.message)}\n}}", "",
        f"fn pk() -> Array<felt252> {{\n    array![{felts(case.public_key)}]\n}}", "",
        f"fn sig() -> Array<felt252> {{\n    array![{felts(case.signature)}]\n}}", "",
        "#[test]", '#[feature("safe_dispatcher")]', "fn probe_true() {",
        "    let sig = sig();",
        "    let Result::Ok(Option::Some(account)) = try_ready(pk(), msg(), sig.span()) else {",
        '        panic!("account setup failed");',
        "    };",
        "    match account.__validate__(array![]) {",
        "        Result::Ok(v) => assert!(v == starknet::VALIDATED),",
        '        Result::Err(_) => panic!("validate rejected"),',
        "    }", "}", "",
        "#[test]", '#[feature("safe_dispatcher")]', "fn probe_false() {",
        "    let sig = sig();",
        "    match try_ready(pk(), msg(), sig.span()) {",
        '        Result::Err(_) => panic!("setup transaction over the limit"),',
        "        Result::Ok(Option::None) => {},",
        "        Result::Ok(Option::Some(account)) => match account.__validate__(array![]) {",
        "            Result::Ok(v) => assert!(v != starknet::VALIDATED),",
        "            Result::Err(data) => assert!(!data.is_empty() && *data.at(0) == 'Account: invalid signature'),",
        "        },",
        "    }", "}", "",
        # The baseline holds for any input, message 0 and malformed keys included.
        "#[test]", '#[feature("safe_dispatcher")]', "fn probe_base() {",
        "    let sig = sig();",
        "    let _account = try_ready(pk(), msg(), sig.span());",
        "    assert!(sig.len() + 1 != 0);", "}", "",
    ])

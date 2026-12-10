"""The evaluator's own Cairo tests, generated into the account package (pq-accounts/contracts/tests).

The candidate's crate is an ordinary dependency there, so its `#[cfg(test)]` code is never compiled
into what is measured. Three kinds of test:

- a held-out signature is a pair, score_<case> and base_<case>: both deploy an ML-DSA-87 account
  for its key, run every setup transaction and set up the transaction; only score_ calls
  `__validate__`, so the difference between the two is what the transaction's validation costs;
- setup_<key> runs the setup on its own (its L2 gas minus none_<key>'s is what setting up an
  account costs) and, like every test that sets an account up, fails when one setup transaction
  uses more than SETUP_GAS_LIMIT;
- a check, ok_<case> or no_<case>, asks the account's path at the crate level (every part of the
  key's work, then the cached check) and must answer the expected verdict without panicking.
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
use pq_accounts::accounts::ml_dsa_87::{{IMlDsa87CacheDispatcher, IMlDsa87CacheDispatcherTrait}};
use pq_accounts::utils::interface::{{IPqAccountDispatcher, IPqAccountDispatcherTrait}};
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
        call = f"verify({hex(case.message)}, pk.span(), sig.span())"
        prefix, assertion = ("ok", call) if case.expect else ("no", f"!{call}")
        out += ["#[test]", f"fn {prefix}_{case.name}() {{", f"    let pk = {keys[case.public_key]}();",
                f"    let sig = sig_{case.name}();", f"    assert!({assertion});", "}", ""]
    return "\n".join(out)


def render_probe(case: Case) -> str:
    """Three tests for one input: which of probe_true / probe_false passes is the verdict; the
    difference between that one and probe_base, which builds the key's parts and nothing else, is
    what the cached check costs."""
    call = f"verify({hex(case.message)}, pk.span(), sig.span())"
    return "\n".join([
        CRATE,
        f"fn pk() -> Array<felt252> {{\n    array![{felts(case.public_key)}]\n}}", "",
        f"fn sig() -> Array<felt252> {{\n    array![{felts(case.signature)}]\n}}", "",
        "#[test]", "fn probe_true() {", "    let pk = pk();", "    let sig = sig();",
        f"    assert!({call});", "}", "",
        "#[test]", "fn probe_false() {", "    let pk = pk();", "    let sig = sig();",
        f"    assert!(!{call});", "}", "",
        # The baseline holds for any input, message 0 included: it only builds the parts.
        "#[test]", "fn probe_base() {", "    let pk = pk();", "    let sig = sig();",
        "    let _stored = parts(pk.span());", "    assert!(sig.len() + 1 != 0);", "}", "",
    ])

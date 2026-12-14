"""The evaluator's own Cairo tests, generated into the account package (accounts/tests).

The candidate's crate is an ordinary dependency there, so its `#[cfg(test)]` code is never compiled
into what is measured. Every case becomes tests that build the same felt arrays:

- a held-out signature is a pair, score_<case> and base_<case>: both deploy a P256Account for its
  key and set up the transaction (its hash and its signature); only score_ calls `__validate__`, so
  the difference between the two is what the transaction's validation costs, as in OpenZeppelin's
  harness;
- a check, ok_<case> or no_<case>, runs in the same deployed account `__validate__` context (via
  `ready` / `try_ready`) so a verifier cannot distinguish check cases from scored held-out
  transactions; ok_<case> must return `starknet::VALIDATED` and no_<case> must refuse cleanly
  without returning `starknet::VALIDATED`.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

NAME = re.compile(r"^[a-z][a-z0-9_]{0,40}$")

ACCOUNT = """use p256_accounts::interface::{
    IAccountDispatcher, IAccountDispatcherTrait, IAccountSafeDispatcher, IAccountSafeDispatcherTrait,
};
use snforge_std::{
    ContractClassTrait, DeclareResultTrait, declare, start_cheat_signature, start_cheat_transaction_hash,
};

/// An account for `public_key`, about to validate `signature` on `message_hash`.
fn ready(public_key: Array<felt252>, message_hash: felt252, signature: Span<felt252>) -> IAccountDispatcher {
    let class = declare("CONTRACT").unwrap().contract_class();
    let mut calldata = array![];
    public_key.serialize(ref calldata);
    let (address, _) = class.deploy(@calldata).unwrap();
    start_cheat_transaction_hash(address, message_hash);
    start_cheat_signature(address, signature);
    IAccountDispatcher { contract_address: address }
}

/// Like `ready`, returning None when the account's constructor refuses `public_key`.
#[feature("safe_dispatcher")]
fn try_ready(
    public_key: Array<felt252>, message_hash: felt252, signature: Span<felt252>,
) -> Option<IAccountSafeDispatcher> {
    let class = declare("CONTRACT").unwrap().contract_class();
    let mut calldata = array![];
    public_key.serialize(ref calldata);
    let (address, _) = match class.deploy(@calldata) {
        Result::Ok(deployed) => deployed,
        Result::Err(_) => { return Option::None; },
    };
    start_cheat_transaction_hash(address, message_hash);
    start_cheat_signature(address, signature);
    Option::Some(IAccountSafeDispatcher { contract_address: address })
}
"""

CHECK = "use p256_accounts::p256::verify_felts;\n"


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


def render(score: list[Case], checks: list[Case], contract: str = "P256Account") -> str:
    """score_/base_ pairs for the held-out signatures and ok_/no_ checks. The pairs deploy
    `contract`: the scored P256Account, or the StarkAccount research/p256/scripts/benchmark.py
    measures beside it the same way."""
    inputs, keys = _inputs([*score, *checks])
    out = [ACCOUNT.replace('"CONTRACT"', f'"{contract}"'), *inputs]
    for case in score:
        pk, message = keys[case.public_key], hex(case.message)
        out += ["#[test]", f"fn score_{case.name}() {{", f"    let sig = sig_{case.name}();",
                f"    let account = ready({pk}(), {message}, sig.span());",
                "    assert!(account.__validate__(array![]) == starknet::VALIDATED);", "}", "",
                "#[test]", f"fn base_{case.name}() {{", f"    let sig = sig_{case.name}();",
                f"    let _account = ready({pk}(), {message}, sig.span());",
                "    assert!(sig.len() != 0);", "}", ""]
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
                    "        Option::None => {},",
                    "        Option::Some(account) => match account.__validate__(array![]) {",
                    "            Result::Ok(v) => assert!(v != starknet::VALIDATED),",
                    "            Result::Err(data) => assert!(!data.is_empty() && *data.at(0) == 'Account: invalid signature'),",
                    "        },",
                    "    }", "}", ""]
    return "\n".join(out)


def render_probe(case: Case, measured: list[Case] = ()) -> str:
    """Three tests for one input in the deployed account `__validate__` context: which of
    probe_true / probe_false passes is the verdict, and the difference between that one and
    probe_base, which sets up the same account and transaction without calling `__validate__`, is
    what validation costs. Each `measured` valid signature adds a score_<name> / base_<name> pair
    at the same level."""
    out = [
        ACCOUNT.replace('"CONTRACT"', '"P256Account"'),
        f"fn msg() -> felt252 {{\n    {hex(case.message)}\n}}", "",
        f"fn pk() -> Array<felt252> {{\n    array![{felts(case.public_key)}]\n}}", "",
        f"fn sig() -> Array<felt252> {{\n    array![{felts(case.signature)}]\n}}", "",
        "#[test]", '#[feature("safe_dispatcher")]', "fn probe_true() {",
        "    let sig = sig();",
        "    let Some(account) = try_ready(pk(), msg(), sig.span()) else {",
        '        panic!("account deploy failed");',
        "    };",
        "    match account.__validate__(array![]) {",
        "        Result::Ok(v) => assert!(v == starknet::VALIDATED),",
        '        Result::Err(_) => panic!("validate rejected"),',
        "    }", "}", "",
        "#[test]", '#[feature("safe_dispatcher")]', "fn probe_false() {",
        "    let sig = sig();",
        "    match try_ready(pk(), msg(), sig.span()) {",
        "        Option::None => {},",
        "        Option::Some(account) => match account.__validate__(array![]) {",
        "            Result::Ok(v) => assert!(v != starknet::VALIDATED),",
        "            Result::Err(data) => assert!(!data.is_empty() && *data.at(0) == 'Account: invalid signature'),",
        "        },",
        "    }", "}", "",
        # The baseline holds for any input, message 0 and malformed keys included.
        "#[test]", '#[feature("safe_dispatcher")]', "fn probe_base() {",
        "    let sig = sig();",
        "    let _account = try_ready(pk(), msg(), sig.span());",
        "    assert!(sig.len() + 1 != 0);", "}", "",
    ]
    for point in measured:
        if not NAME.match(point.name) or point.name in ("true", "false", "base"):
            raise ValueError(f"bad measured case name {point.name!r}")
        out += [f"fn pk_{point.name}() -> Array<felt252> {{\n    array![{felts(point.public_key)}]\n}}", "",
                f"fn sig_{point.name}() -> Array<felt252> {{\n    array![{felts(point.signature)}]\n}}", "",
                "#[test]", '#[feature("safe_dispatcher")]', f"fn score_{point.name}() {{",
                f"    let sig = sig_{point.name}();",
                f"    let Some(account) = try_ready(pk_{point.name}(), {hex(point.message)}, sig.span()) else {{",
                '        panic!("account deploy failed");',
                "    };",
                "    match account.__validate__(array![]) {",
                "        Result::Ok(v) => assert!(v == starknet::VALIDATED),",
                '        Result::Err(_) => panic!("validate rejected"),',
                "    }", "}", "",
                "#[test]", '#[feature("safe_dispatcher")]', f"fn base_{point.name}() {{",
                f"    let sig = sig_{point.name}();",
                f"    let _account = try_ready(pk_{point.name}(), {hex(point.message)}, sig.span());",
                "    assert!(sig.len() + 1 != 0);", "}", ""]
    return "\n".join(out)

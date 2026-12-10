"""The evaluator's own Cairo tests, generated into the account package (accounts/tests).

The candidate's crate is an ordinary dependency there, so its `#[cfg(test)]` code is never compiled
into what is measured. Every case becomes tests that build the same felt arrays:

- a held-out signature is a pair, score_<case> and base_<case>: both deploy a P256Account for its
  key and set up the transaction (its hash and its signature); only score_ calls `__validate__`, so
  the difference between the two is what the transaction's validation costs, as in OpenZeppelin's
  harness;
- a check, ok_<case> or no_<case>, asks the account's own check at the crate level
  (`p256_accounts::p256::verify_felts`, what `__validate__` asks of the stored key) and must answer
  the expected verdict without panicking.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

NAME = re.compile(r"^[a-z][a-z0-9_]{0,40}$")

ACCOUNT = """use p256_accounts::interface::{IAccountDispatcher, IAccountDispatcherTrait};
use p256_accounts::p256::verify_felts;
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
        call = f"verify_felts({hex(case.message)}, pk.span(), sig.span())"
        prefix, assertion = ("ok", call) if case.expect else ("no", f"!{call}")
        out += ["#[test]", f"fn {prefix}_{case.name}() {{", f"    let pk = {keys[case.public_key]}();",
                f"    let sig = sig_{case.name}();", f"    assert!({assertion});", "}", ""]
    return "\n".join(out)


def render_probe(case: Case, measured: list[Case] = ()) -> str:
    """Three tests for one input: which of probe_true / probe_false passes is the verdict, and the
    difference between that one and probe_base, which only builds the arrays, is what the account's
    check costs. Each `measured` valid signature adds a score_<name> / base_<name> pair at the same
    level."""
    call = f"verify_felts({hex(case.message)}, pk.span(), sig.span())"
    out = [
        CHECK,
        f"fn pk() -> Array<felt252> {{\n    array![{felts(case.public_key)}]\n}}", "",
        f"fn sig() -> Array<felt252> {{\n    array![{felts(case.signature)}]\n}}", "",
        "#[test]", "fn probe_true() {", "    let pk = pk();", "    let sig = sig();",
        f"    assert!({call});", "}", "",
        "#[test]", "fn probe_false() {", "    let pk = pk();", "    let sig = sig();",
        f"    assert!(!{call});", "}", "",
        # The baseline holds for any input, message 0 included: it only builds the arrays.
        "#[test]", "fn probe_base() {", "    let pk = pk();", "    let sig = sig();",
        "    assert!(pk.len() + sig.len() != 0);", "}", "",
    ]
    for point in measured:
        if not NAME.match(point.name) or point.name in ("true", "false", "base"):
            raise ValueError(f"bad measured case name {point.name!r}")
        verify = f"verify_felts({hex(point.message)}, pk.span(), sig.span())"
        out += [f"fn pk_{point.name}() -> Array<felt252> {{\n    array![{felts(point.public_key)}]\n}}", "",
                f"fn sig_{point.name}() -> Array<felt252> {{\n    array![{felts(point.signature)}]\n}}", "",
                "#[test]", f"fn score_{point.name}() {{", f"    let pk = pk_{point.name}();",
                f"    let sig = sig_{point.name}();", f"    assert!({verify});", "}", "",
                "#[test]", f"fn base_{point.name}() {{", f"    let pk = pk_{point.name}();",
                f"    let sig = sig_{point.name}();",
                f"    assert!(pk.len() + sig.len() != 0 && {hex(point.message)} != 0);", "}", ""]
    return "\n".join(out)

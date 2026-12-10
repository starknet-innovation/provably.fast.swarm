"""The evaluator's own Cairo package: generated tests that call the candidate's verifier.

The package depends on the candidate's `pqbench_slh_dsa_128s` as an ordinary dependency, so the
candidate's `#[cfg(test)]` code is never compiled into what is measured. Every case becomes a
pair of tests that build the same felt arrays; only one calls `verify`. The gas of a call is
the difference between the two, as in OpenZeppelin's harness.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

PACKAGE = "slhdsa_eval"
NAME = re.compile(r"^[a-z][a-z0-9_]{0,40}$")

SCARB_TOML = """[package]
name = "slhdsa_eval"
version.workspace = true
edition.workspace = true
cairo-version.workspace = true
scarb-version.workspace = true

[dependencies]
starknet.workspace = true
pqbench_interface.workspace = true
pqbench_slh_dsa_128s = { path = "../crates/slh_dsa_128s" }

[dev-dependencies]
snforge_std.workspace = true
assert_macros.workspace = true

[tool]
scarb.workspace = true
"""

LIB_CAIRO = "//! The evaluator's tests live in tests/; this crate has no code of its own.\n"


@dataclass(frozen=True)
class Case:
    """One verify call: `expect` is True (must accept), False (must reject) or None (measure)."""
    name: str
    message: int
    public_key: tuple[int, ...]
    signature: tuple[int, ...]
    expect: bool | None


def _felts(values: tuple[int, ...]) -> str:
    return ", ".join(hex(v) for v in values)


def render(score: list[Case], checks: list[Case]) -> str:
    """Tests named score_<case> / base_<case> (measured pairs) and ok_<case> / no_<case>."""
    seen: set[str] = set()
    keys: dict[tuple[int, ...], str] = {}
    out = [
        "use pqbench_slh_dsa_128s::SlhDsa128sVerifier;",
        "use pqbench_interface::PqSignatureVerifier;",
        "",
    ]
    for case in [*score, *checks]:
        if not NAME.match(case.name) or case.name in seen:
            raise ValueError(f"bad or repeated case name {case.name!r}")
        seen.add(case.name)
        if case.public_key not in keys:
            keys[case.public_key] = f"pk_{len(keys)}"
            out += [f"fn {keys[case.public_key]}() -> Array<felt252> {{",
                    f"    array![{_felts(case.public_key)}]", "}", ""]
        out += [f"fn sig_{case.name}() -> Array<felt252> {{",
                f"    array![{_felts(case.signature)}]", "}", ""]
    for case in score:
        pk, call = keys[case.public_key], f"SlhDsa128sVerifier::verify({hex(case.message)}, pk.span(), sig.span())"
        out += ["#[test]", f"fn score_{case.name}() {{", f"    let pk = {pk}();",
                f"    let sig = sig_{case.name}();", f"    assert!({call});", "}", "",
                "#[test]", f"fn base_{case.name}() {{", f"    let pk = {pk}();",
                f"    let sig = sig_{case.name}();",
                f"    assert!(pk.len() + sig.len() != 0 && {hex(case.message)} != 0);", "}", ""]
    for case in checks:
        pk, call = keys[case.public_key], f"SlhDsa128sVerifier::verify({hex(case.message)}, pk.span(), sig.span())"
        if case.expect is None:
            raise ValueError("checks need an expected verdict")
        prefix, assertion = ("ok", call) if case.expect else ("no", f"!{call}")
        out += ["#[test]", f"fn {prefix}_{case.name}() {{", f"    let pk = {pk}();",
                f"    let sig = sig_{case.name}();", f"    assert!({assertion});", "}", ""]
    return "\n".join(out)


def render_probe(case: Case, measured: list[Case] = ()) -> str:
    """Three tests for one input: which of probe_true / probe_false passes is the verdict. Each
    `measured` valid signature adds a score_<name> / base_<name> pair, as render does."""
    call = f"SlhDsa128sVerifier::verify({hex(case.message)}, pk.span(), sig.span())"
    out = [
        "use pqbench_slh_dsa_128s::SlhDsa128sVerifier;",
        "use pqbench_interface::PqSignatureVerifier;",
        "",
        f"fn pk() -> Array<felt252> {{\n    array![{_felts(case.public_key)}]\n}}",
        "",
        f"fn sig() -> Array<felt252> {{\n    array![{_felts(case.signature)}]\n}}",
        "",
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
        verify = f"SlhDsa128sVerifier::verify({hex(point.message)}, pk.span(), sig.span())"
        out += [f"fn pk_{point.name}() -> Array<felt252> {{\n    array![{_felts(point.public_key)}]\n}}", "",
                f"fn sig_{point.name}() -> Array<felt252> {{\n    array![{_felts(point.signature)}]\n}}", "",
                "#[test]", f"fn score_{point.name}() {{", f"    let pk = pk_{point.name}();",
                f"    let sig = sig_{point.name}();", f"    assert!({verify});", "}", "",
                "#[test]", f"fn base_{point.name}() {{", f"    let pk = pk_{point.name}();",
                f"    let sig = sig_{point.name}();",
                f"    assert!(pk.len() + sig.len() != 0 && {hex(point.message)} != 0);", "}", ""]
    return "\n".join(out)

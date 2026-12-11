"""Versioned source policy and host-side preflight for the internal whole-proof lane.

Internal issue #292 keeps this lane apart from public intake: it has its own policy file,
digest, and receipt schema, and the public participant bundle does not change.
Per-file scanning reuses the public preflight's primitives, so both lanes find
unsafe tokens, detached-work identifiers, and cfg(test) regions identically.
Nothing here runs or measures candidate code.
"""
from __future__ import annotations

import hashlib
import json
import re
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

try:  # in-repository package import
    from . import public_preflight as pp
except ImportError:  # flat import from the participant bundle
    import public_preflight as pp  # type: ignore[no-redef]

# Step three's policy: the 100-bit season's v2 surface and rules over the mainnet season's base,
# the 100-bit season's last frontier 501c2958 at StarkWare's own settings (the consts of
# StarkWare's dd1787bc), in our fork. The earlier policies, internal-stwo-prover-tier5-v1.json,
# internal-stwo-prover-provable-v1.json and internal-stwo-prover-provable-100-v1.json and -v2.json,
# stay beside it for the contracts they pinned.
POLICY_NAME = "internal-stwo-prover-mainnet-v1.json"
BASE_REPOSITORY = "https://github.com/starknet-innovation/proving.git"
BASE_COMMIT = "9df00f2249b61849be69cc14942742d0c1f81ad2"
BASE_TREE = "d8c851a5b6ed6065ace016a7edcf20b25cde83d1"
_REPOSITORY_POLICY = Path(__file__).resolve().parents[1] / "policies" / POLICY_NAME
# The participant bundle ships the same pinned bytes beside this module.
POLICY_FILE = (_REPOSITORY_POLICY if _REPOSITORY_POLICY.is_file()
               else Path(__file__).resolve().parent / POLICY_NAME)
# SHA-256 of POLICY_FILE's exact bytes; the Worker pins the same value. A new
# surface is a new file and a new pin, never an edit in place.
POLICY_SHA256 = "99a96bbb820f57171347a91ea91d4c2b20284e14a57e2a1816ac65a8c8c2601b"
# The policy this one replaces. Until the Worker opens the mainnet season, the evaluator still
# enforces it, and a submit says to wait for the switch instead of asking for a newer client.
SUPERSEDED_POLICY_SHA256 = "4848939fe55b6dfce3026de4915635fc9847856987db2f65cb9e7d84b129270a"
POLICY_SCHEMA = "provably.fast/internal-source-policy/v2"
POLICY_ID = "stwo-prover-mainnet-internal-v1"
RECEIPT_SCHEMA = "provably.fast/internal-preflight/v1"
TOOLCHAIN = "nightly-2026-01-15"
# The whole prover build: every workspace crate the privacy prover binary depends on
# (its cargo dependency closure at the pinned commit), prover-only and shared alike. Proofs
# must stay byte-identical to the reference prover's, and the verifier the evaluator runs is
# a separate pristine build, so no edit here can change what is proved or what verifies.
# New .rs files are allowed under the directory roots.
SURFACE_ROOTS = (
    "crates/adapter/src/",
    "crates/air-utils/src/",
    "crates/air-utils-derive/src/",
    "crates/cairo-air/src/",
    "crates/cairo-program-runner-lib/src/",
    "crates/cairo-serialize/src/",
    "crates/cairo-serialize-derive/src/",
    "crates/cairo_verifier/src/",
    "crates/circuit_common/src/",
    "crates/circuit_prover/src/",
    "crates/circuit_serialize/src/",
    "crates/circuit_verifier/src/",
    "crates/circuits/src/",
    "crates/common/src/",
    "crates/constraint-framework/src/",
    "crates/leaf_proof_format/src/",
    "crates/prover/src/",
    "crates/privacy_circuit_verify/src/",
    "crates/privacy_prove/src/",
    "crates/stark_verifier/src/",
    "crates/stwo/src/",
)
# The manifests of those crates take workspace dependencies only, and Cargo.lock may change
# dependency lists but never the set of packages, so no new code enters the build.
MANIFESTS = tuple(f"crates/{crate}/Cargo.toml" for crate in (
    "adapter", "air-utils", "air-utils-derive", "cairo-air", "cairo-program-runner-lib", "cairo-serialize", "cairo-serialize-derive", "cairo_verifier", "circuit_common", "circuit_prover", "circuit_serialize", "circuit_verifier", "circuits", "common", "constraint-framework", "leaf_proof_format", "prover", "privacy_circuit_verify", "privacy_prove", "stark_verifier", "stwo",
)) + ("Cargo.lock",)
MAX_SURFACE_FILES = 1200
EXCLUDED = (
    # The CPU reference backend; simd/fri.rs also calls into it at run time.
    "crates/stwo/src/prover/backend/cpu/",
    # `#[cfg(test)] pub mod blake2s_ref;`: the oracle simd/blake2s.rs tests compare against.
    "crates/stwo/src/prover/backend/simd/blake2s_ref.rs",
    # Verifier-named code stays out of the edit surface (internal #224).
    "crates/stwo/src/prover/lookups/gkr_verifier.rs",
)
# Where `unsafe` may grow: Stwo's SIMD backend, which upstream writes with it. FFI is frozen
# everywhere (see _foreign_violations), and asm, libc and the file and process APIs stay out, so
# what the keyword buys there is pointer and intrinsic code. Pointer code can still reach a C
# function by its address; the build and proof sandboxes (no network, no capabilities) contain
# it, and every proof must still verify and match the frontier's byte for byte. Elsewhere
# `unsafe` stays at the pinned count, except the uninitialised-column calls the witness code
# already makes (see _UNINITIALIZED_HEAD).
SIMD_UNSAFE_ROOT = "crates/stwo/src/prover/backend/simd/"
# D1 stores a job's patch in its row, and D1 rows stop at 2,000,000 bytes (auth migration 0043).
MAX_PATCH_BYTES = 1_572_864
RULES = {
    "changed_file_status": "MODIFIED_OR_NEW_REGULAR_FILE",
    "manifests": "WORKSPACE_DEPENDENCIES_ONLY_LOCKED_PACKAGES_UNCHANGED",
    "detached_work": "ZERO_NET_NEW_DETACHED_EXECUTION_IDENTIFIERS",
    "protected_regions": "BASE_CFG_TEST_REGIONS",
    "inner_attributes": "CRATE_ROOTS_FROZEN_ELSEWHERE_NO_NEW_CFG",
    "foreign_items": "EXTERN_BLOCKS_FROZEN",
    "token_patterns": [
        "unsafe", "target_feature(", "spawn", "spawn_fifo", "spawn_broadcast",
        "spawn_unchecked", "build_global", "build_scoped", "pthread_create",
        "fork", "vfork", "posix_spawn",
    ],
    "unsafe_tokens": "ZERO_NET_NEW_EXECUTABLE_TOKENS_EXCEPT_SIMD_BACKEND_UNSAFE_AND_UNINITIALIZED_CALLS",
    "unsafe_root": SIMD_UNSAFE_ROOT,
}
TRUTH_LABEL = "INTERNAL_STATIC_SOURCE_POLICY_NOT_AN_EVALUATION"
RECEIPT_TRUTH_LABEL = "INTERNAL_STATIC_POLICY_CONFORMANCE_NOT_AN_EVALUATION"
_HEX40 = re.compile(r"[0-9a-f]{40}")
# Compile-time and host inputs a patch may not add: file includes, env, link/path/symbol
# attributes, std::fs/process/os/env/net, File/Command, libc/nix/rustix, and std aliases that hide
# them. The pinned prover uses a few; a patch keeps those and never adds one. The evaluator's build
# applies the same rule.
EXTERNAL_COMPILE_INPUT = re.compile(
    r"(?:"
    r"\b(?:r#)?(?:include|include_bytes|include_str|global_asm|asm)\b"
    r"|\b(?:r#)?(?:env|option_env)\b"
    r"|\b(?:r#)?(?:no_mangle|export_name|link_section)\b"
    r"|\blink\b"
    r"|\bpath\s*="
    r")"
)
EXTERNAL_COMPILE_ATTRIBUTE = re.compile(
    r"#\s*!?\s*\[[^\]]*\b(?:path\s*=|link\s*\(|(?:r#)?(?:no_mangle|export_name|link_section)\b)",
    re.DOTALL,
)
HOST_RUNTIME_INPUT = re.compile(
    r"(?:"
    r"\b(?:r#)?std\s*::\s*(?:r#)?(?:fs|process|os|env|net)\b"
    r"|\b(?:r#)?(?:File|OpenOptions|Command)\s*::"
    r"|\b(?:r#)?(?:libc|nix|rustix)\s*::"
    r")",
    re.DOTALL,
)
STD_ALIAS = re.compile(
    r"\bextern\s+crate\s+(?:r#)?(?:std|libc|nix|rustix)\b",
    re.DOTALL,
)
_USE_KEYWORD = re.compile(r"(?<!r#)(?<!::)\buse\b")
_USE_TOKEN = re.compile(r"::|[{}*,]|(?:r#)?[A-Za-z_][A-Za-z0-9_]*")
_FORBIDDEN_STD_MODULES = ("fs", "process", "os", "env", "net")
_FORBIDDEN_HOST_CRATES = ("libc", "nix", "rustix")
_FORBIDDEN_STD_SET = frozenset(_FORBIDDEN_STD_MODULES)
_FORBIDDEN_CRATE_SET = frozenset(_FORBIDDEN_HOST_CRATES)
_FORBIDDEN_DIRECT_PATTERNS = (
    *(re.compile(rf"\b(?:r#)?std\s*::\s*(?:r#)?{mod}\b", re.DOTALL) for mod in _FORBIDDEN_STD_MODULES),
    *(re.compile(rf"\b(?:r#)?{crate}\s*::", re.DOTALL) for crate in _FORBIDDEN_HOST_CRATES),
    re.compile(r"\b(?:r#)?(?:File|OpenOptions|Command)\s*::", re.DOTALL),
)
_USE_SLOT_KEYS = (
    *(f"std:{mod}" for mod in _FORBIDDEN_STD_MODULES),
    *_FORBIDDEN_HOST_CRATES,
    "alias",
    "depth_exceeded",
)
MAX_USE_TREE_DEPTH = 32


class _UseTreeDepthExceeded(Exception):
    """Internal sentinel when a Rust `use` tree nests braces deeper than MAX_USE_TREE_DEPTH."""


def _classify_use_leaf(
    prefix: list[str], leaf: str, alias: str | None, counts: dict[str, int],
) -> None:
    """Classify one resolved `use` leaf directly in O(1) extra space without accumulating tuples."""
    head = prefix[0] if prefix else leaf
    if head in _FORBIDDEN_CRATE_SET:
        counts[head] += 1
        if alias is not None or (prefix and leaf == "*"):
            counts["alias"] += 1
        return
    if head != "std":
        return
    first_non_self: str | None = None
    for seg in prefix[1:]:
        if seg != "self":
            first_non_self = seg
            break
    if first_non_self is None and prefix and leaf != "self":
        first_non_self = leaf
    if first_non_self in _FORBIDDEN_STD_SET:
        counts[f"std:{first_non_self}"] += 1
    elif first_non_self == "*":
        counts["alias"] += 1
    elif first_non_self is None and alias is not None:
        counts["alias"] += 1


def _parse_use_tree(
    tokens: list[str], pos: int, prefix: list[str], counts: dict[str, int], depth: int = 0,
) -> int:
    """Walk one Rust `use` tree using a single shared mutable `prefix` stack and classify each leaf
    directly in O(1) extra space (zero leaf-tuple accumulation).

    Raises `_UseTreeDepthExceeded` if brace nesting exceeds `MAX_USE_TREE_DEPTH`, preventing
    hostile deeply nested inputs from triggering `RecursionError`.
    """
    if depth > MAX_USE_TREE_DEPTH:
        raise _UseTreeDepthExceeded()
    if pos < len(tokens) and tokens[pos] == "::":
        pos += 1
    pushed = 0
    try:
        while pos < len(tokens):
            token = tokens[pos]
            if token == "{":
                if depth + 1 > MAX_USE_TREE_DEPTH:
                    raise _UseTreeDepthExceeded()
                pos += 1
                while pos < len(tokens) and tokens[pos] != "}":
                    if tokens[pos] == ",":
                        pos += 1
                        continue
                    next_pos = _parse_use_tree(tokens, pos, prefix, counts, depth + 1)
                    pos = next_pos if next_pos > pos else pos + 1
                    if pos < len(tokens) and tokens[pos] == ",":
                        pos += 1
                if pos < len(tokens) and tokens[pos] == "}":
                    pos += 1
                return pos
            if token == "*":
                _classify_use_leaf(prefix, "*", None, counts)
                return pos + 1
            if token in (",", "}"):
                if pushed > 0:
                    leaf = prefix.pop()
                    pushed -= 1
                    _classify_use_leaf(prefix, leaf, None, counts)
                return pos
            if token == "::":
                pos += 1
                continue
            ident = token[2:] if token.startswith("r#") else token
            pos += 1
            if pos < len(tokens) and tokens[pos] == "::":
                prefix.append(ident)
                pushed += 1
                pos += 1
                continue
            alias: str | None = None
            if pos < len(tokens) and tokens[pos] == "as":
                pos += 1
                if pos < len(tokens) and tokens[pos] not in ("::", "{", "}", ",", "*"):
                    raw_alias = tokens[pos]
                    alias = raw_alias[2:] if raw_alias.startswith("r#") else raw_alias
                    pos += 1
            _classify_use_leaf(prefix, ident, alias, counts)
            return pos
        if pushed > 0:
            leaf = prefix.pop()
            pushed -= 1
            _classify_use_leaf(prefix, leaf, None, counts)
        return pos
    finally:
        if pushed > 0:
            del prefix[-pushed:]


def _scan_use_statements(code: str) -> dict[str, int]:
    """Count forbidden per-module host-runtime imports, std/host-crate aliases, and over-nested
    `use` trees across balanced-brace Rust `use` statements in strictly O(N) linear time.

    Security-boundary invariant: after this scan passes with zero net-new counts in every per-module
    slot, untrusted candidate Rust source cannot import forbidden host-runtime modules (`std::fs`,
    `std::env`, `std::net`, `std::process`, `std::os`, or host crates `libc`, `nix`, `rustix`), swap
    a baseline import of one forbidden module for another, or bind an alias/glob over `std` or those
    host crates through any nested `use` tree. Any `use` tree deeper than `MAX_USE_TREE_DEPTH` is
    counted as a policy violation rather than raising `RecursionError`, so both local preflight and
    the hosted runner fail closed as a candidate policy rejection instead of an infrastructure error.
    """
    counts = {key: 0 for key in _USE_SLOT_KEYS}
    search_pos = 0
    length = len(code)
    while search_pos < length:
        match = _USE_KEYWORD.search(code, search_pos)
        if match is None:
            break
        cursor = match.end()
        while cursor < length and code[cursor].isspace():
            cursor += 1
        # Rust 2024 precise capturing (`impl Trait + use<'a>`) is not a `use` import.
        if cursor >= length or (
            code[cursor] not in (":", "{") and not (code[cursor].isalpha() or code[cursor] == "_")
        ):
            search_pos = cursor
            continue
        start = cursor
        depth = 0
        too_deep = False
        nested_use = False
        while cursor < length:
            ch = code[cursor]
            if ch == "{":
                depth += 1
                if depth > MAX_USE_TREE_DEPTH:
                    too_deep = True
                    cursor += 1
                    break
            elif ch == "}":
                if depth == 0:
                    break
                depth -= 1
            elif ch == ";":
                break
            elif ch in (")", "]") and depth == 0:
                break
            elif ch == "u" and code[cursor:cursor + 3] == "use" and _USE_KEYWORD.match(code, cursor) is not None:
                nested_use = True
                break
            cursor += 1
        if too_deep:
            counts["depth_exceeded"] += 1
            while cursor < length and code[cursor] in ("{", "}", " ", "\t", "\n"):
                cursor += 1
            search_pos = cursor
            continue
        end = cursor
        search_pos = end if nested_use else (end + 1 if end < length else length)
        if end <= start:
            continue
        tokens = _USE_TOKEN.findall(code, start, end)
        if not tokens:
            continue
        prefix: list[str] = []
        try:
            _parse_use_tree(tokens, 0, prefix, counts, 0)
        except _UseTreeDepthExceeded:
            counts["depth_exceeded"] += 1
    return counts


BUILD_INPUT_PATTERNS = (
    EXTERNAL_COMPILE_INPUT, EXTERNAL_COMPILE_ATTRIBUTE,
    *_FORBIDDEN_DIRECT_PATTERNS, STD_ALIAS,
)


def build_input_counts(text: str) -> list[int]:
    """Per-category and per-module counts of build-input patterns and forbidden `use` trees."""
    state: dict[str, Any] = {"mode": "code"}
    code = "\n".join(pp._strip_rust_noncode(line, state) for line in text.split("\n"))
    use_counts = _scan_use_statements(code)
    return [len(pattern.findall(code)) for pattern in BUILD_INPUT_PATTERNS] + [
        use_counts[key] for key in _USE_SLOT_KEYS
    ]

_EDIT_REPAIR = "Keep edits inside the files and directory roots the internal source policy lists."
# Generated witness files open with this inner attribute. It applies only under cfg(rustfmt),
# which no build sets, so it cannot gate a test; any other inner cfg or cfg_attr still can.
_RUSTFMT_SKIP = re.compile(r"#\s*!\s*\[\s*cfg_attr\s*\(\s*rustfmt\s*,\s*rustfmt(?:_skip|\s*::\s*skip)\s*\)\s*\]")
# A crate root (`crates/<crate>/src/lib.rs` or `main.rs`). Its inner attributes gate, lint and
# enable features for the whole crate, so the policy freezes them instead of refusing the file.
_CRATE_ROOT = re.compile(r"crates/[^/]+/src/(?:lib|main)\.rs")
_INNER_ATTRIBUTE = re.compile(r"#\s*!\s*\[")
# A foreign block: `extern`, an optional ABI string (the scanner blanks a string's body and keeps
# its opening quote) and a brace.
_EXTERN_BLOCK = re.compile(r"(?<!\w)extern\s*(?:\"\s*)?\{")
# Every `extern`, after `#`, `$` or `r#` too. A `macro_rules!` arm can turn any of them into a
# foreign block (`extern crate` and `extern "C" fn` included, by dropping the word after it), so
# a patch adds none, in code or in a string's value, and none moves into a macro.
_EXTERN = re.compile(r"(?<!\w)extern\b")
# The code just before a bracket that opens a macro's input or body: `name!`, `macro_rules! name`.
_MACRO_BRACKET = re.compile(r"(?:\w\s*!|macro_rules\s*!\s*(?:r#)?[A-Za-z_]\w*)\s*\Z")
# Where a string literal starts (`"`, b, c and raw forms), and the rest of the scanner's stops.
_LEXEME = re.compile(r"//|/\*|'|(?<!\w)[bc]?(?:r(#*))?\"")
_CHAR_LITERAL = re.compile(r"'(?:[^'\\\n]|\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]{1,8}\}|.))'")
_ESCAPE = re.compile(r"\\(?:x([0-9a-fA-F]{2})|u\{([0-9a-fA-F_]{1,8})\}|\n\s*|(.))", re.DOTALL)
# paste joins pieces into one identifier, `extern` among them, and a macro can assemble its
# `[<...>]` from tokens it is given, so the file that uses it stays as pinned and no file starts to.
_PASTE = re.compile(r"(?<!\w)paste\b")
# The crates that run inside the compiler and write code (proc-macro = true at the pinned commit).
# What they write is out of the policy's sight, so a patch leaves them as pinned.
PROC_MACRO_ROOTS = ("crates/air-utils-derive/src/", "crates/cairo-serialize-derive/src/")
# The one `unsafe` block a file outside the SIMD backend may add: a call of an `uninitialized`
# constructor (Col, BaseColumn, SecureColumnByCoords, ComponentTrace, LookupData,
# SubComponentInputs, LogupTraceGenerator and the like, by any path) on a plain argument.
_UNINITIALIZED_HEAD = re.compile(
    r"unsafe\s*\{\s*(?:\$?[A-Za-z_]\w*\s*(?:::\s*<[^<>{}();]*>\s*)?::\s*)+uninitialized\s*\(")
_ARGUMENT_TOKEN = re.compile(
    r"\s*(?:(\$?[A-Za-z_]\w*(?:\s*\.\s*(?!len\s*\()[A-Za-z_]\w*)*(?:\s*\.\s*len\s*\(\s*\))?|\d[\d_]*)"
    r"|(<<|>>|\+|-|\*)|(\()|(\)))")


def is_crate_root(path: str) -> bool:
    return _CRATE_ROOT.fullmatch(path) is not None


def _code(text: str) -> str:
    """The file with comments, strings and character literals blanked; columns stay in place."""
    state: dict[str, Any] = {"mode": "code"}
    return "\n".join(pp._strip_rust_noncode(line, state) for line in text.split("\n"))


def _position(code: str, offset: int) -> tuple[int, int]:
    prefix = code[:offset]
    return prefix.count("\n") + 1, len(prefix.rsplit("\n", 1)[-1]) + 1


def _closing(code: str, cursor: int, open_char: str, close_char: str) -> int:
    """The offset just past the bracket that closes the one opened before `cursor`, or -1."""
    depth = 1
    while cursor < len(code) and depth:
        depth += (code[cursor] == open_char) - (code[cursor] == close_char)
        cursor += 1
    return cursor if depth == 0 else -1


def _spans(text: str, opener: re.Pattern[str], open_char: str, close_char: str) -> list[tuple[str, int, int]]:
    """Each bracketed construct the opener starts, walked through balanced brackets, as its original
    text with whitespace collapsed (so string contents count) plus line and column."""
    code, lines = _code(text), text.split("\n")
    found: list[tuple[str, int, int]] = []
    for match in opener.finditer(code):
        end = _closing(code, match.end(), open_char, close_char)
        end = len(code) if end < 0 else end
        (first, first_column), (last, last_column) = _position(code, match.start()), _position(code, end)
        chunk = lines[first - 1:last]
        chunk[-1] = chunk[-1][:last_column - 1]
        chunk[0] = chunk[0][first_column - 1:]
        found.append((" ".join("\n".join(chunk).split()), first, first_column))
    return found


def _inner_test_gates(text: str) -> list[tuple[str, int, int]]:
    """Inner cfg/cfg_attr attributes that could gate tests: all but the rustfmt skip."""
    lines = _code(text).split("\n")
    return [gate for gate in pp._inner_test_gates(text)
            if not _RUSTFMT_SKIP.match(lines[gate[1] - 1], gate[2] - 1)]


def inner_attributes(text: str) -> list[tuple[str, int, int]]:
    """Every inner attribute (`#![...]`) in a file, in order, through balanced brackets."""
    return _spans(text, _INNER_ATTRIBUTE, "[", "]")


def _unescape(body: str) -> str:
    def one(match: re.Match[str]) -> str:
        byte, scalar, other = match.groups()
        if byte or scalar:
            value = int(byte or scalar.replace("_", ""), 16)
            return chr(value) if value <= 0x10FFFF else ""
        return "" if other is None else {"n": "\n", "r": "\r", "t": "\t", "0": "\0"}.get(other, other)
    return _ESCAPE.sub(one, body)


def string_values(text: str) -> list[tuple[str, int]]:
    """Every string literal's value, escapes decoded, and the offset where it starts: what a derive
    macro reads when it parses a string attribute into code (serde's `bound`, for one)."""
    values: list[tuple[str, int]] = []
    index = 0
    while (stop := _LEXEME.search(text, index)) is not None:
        start, token = stop.start(), stop.group(0)
        if token == "//":
            end = text.find("\n", start)
            index = len(text) if end < 0 else end
        elif token == "/*":
            depth, index = 1, start + 2
            while index < len(text) and depth:
                pair = text[index:index + 2]
                depth += (pair == "/*") - (pair == "*/")
                index += 2 if pair in ("/*", "*/") else 1
        elif token == "'":
            literal = _CHAR_LITERAL.match(text, start)
            index = literal.end() if literal else start + 1
        elif stop.group(1) is not None:
            closer = '"' + stop.group(1)
            end = text.find(closer, stop.end())
            end = len(text) if end < 0 else end
            values.append((text[stop.end():end], start))
            index = end + len(closer)
        else:
            end = stop.end()
            while end < len(text) and text[end] != '"':
                end += 2 if text[end] == "\\" else 1
            values.append((_unescape(text[stop.end():end]), start))
            index = end + 1
    return values


def externs(text: str) -> list[tuple[int, int]]:
    """Where each `extern` stands: every one in code and every one in a string's value."""
    code = _code(text)
    return sorted([_position(code, match.start()) for match in _EXTERN.finditer(code)]
                  + [_position(text, start) for value, start in string_values(text)
                     for _match in _EXTERN.finditer(value)])


def macro_externs(text: str) -> list[tuple[int, int]]:
    """Each `extern` in code inside a macro's input or body (`name!(...)`, `macro_rules! name {...}`),
    where an arm could drop a frozen block's declarations and write new ones around its `extern`."""
    code = _code(text)
    starts = {match.start() for match in _EXTERN.finditer(code)}
    found: list[tuple[int, int]] = []
    opened: list[bool] = []
    for offset, char in enumerate(code):
        if offset in starts and any(opened):
            found.append(_position(code, offset))
        elif char in "([{":
            opened.append(_MACRO_BRACKET.search(code, max(0, offset - 128), offset) is not None)
        elif char in ")]}" and opened:
            opened.pop()
    return found


def foreign_blocks(text: str) -> list[tuple[str, int, int]]:
    """Every `extern { ... }` block in a file, in order: its FFI declarations, which the policy
    freezes, since a new foreign function is a new way out of the sandbox."""
    return _spans(text, _EXTERN_BLOCK, "{", "}")


def _plain_argument(argument: str) -> bool:
    """Identifiers, fields, `.len()`, integers and `+ - * << >>` between them, in parentheses:
    no other call and nothing the unsafe block could lend to."""
    cursor, depth, expect_term = 0, 0, True
    while cursor < len(argument):
        if argument[cursor:].strip() == "":
            break
        match = _ARGUMENT_TOKEN.match(argument, cursor)
        if match is None:
            return False
        term, operator, opening, closing = match.groups()
        if term is not None:
            if not expect_term:
                return False
            expect_term = False
        elif opening is not None:
            if not expect_term:
                return False
            depth += 1
        elif closing is not None:
            if expect_term or depth == 0:
                return False
            depth -= 1
        else:
            if expect_term:
                return False
            expect_term = True
        cursor = match.end()
    return depth == 0 and not expect_term


def _uninitialized_call_starts(code: str) -> set[int]:
    """Offsets of each `unsafe` that opens nothing but `PATH::uninitialized(plain argument)`."""
    starts = set()
    for match in _UNINITIALIZED_HEAD.finditer(code):
        end = _closing(code, match.end(), "(", ")")
        if end < 0 or not _plain_argument(code[match.end():end - 1]):
            continue
        if re.match(r"\s*\}", code[end:]):
            starts.add(match.start())
    return starts


def counted_executable_tokens(text: str, path: str) -> list[tuple[str, int, int]]:
    """The executable tokens a file is charged for. `target_feature(` always counts; `unsafe`
    counts outside the SIMD backend, except where it opens an uninitialised-column call."""
    code = _code(text)
    allowed = _uninitialized_call_starts(code)
    tokens = []
    for match in pp._executable_token_matches(code):
        if match.group(0) == "unsafe" and (path.startswith(SIMD_UNSAFE_ROOT) or match.start() in allowed):
            continue
        label = "unsafe" if match.group(0).startswith("unsafe") else "target_feature("
        tokens.append((label, *_position(code, match.start())))
    return tokens


class InternalPolicyError(RuntimeError):
    """The policy file or evaluator checkout cannot be trusted; never a candidate fault."""


def source_map_digest(policy: InternalSourcePolicy) -> str:
    """Match the Worker's digest of the sorted path-to-base-blob map."""
    entries = sorted(policy.base_blobs.items())
    encoded = json.dumps(entries, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    return hashlib.sha256(encoded).hexdigest()


def _infrastructure(exc: pp.PreflightError, args: tuple[str, ...]) -> None:
    # The shared runner turns OSError and subprocess failures into PreflightError;
    # on the evaluator host those are outages, never a candidate's fault.
    if isinstance(exc.__cause__, (OSError, subprocess.SubprocessError)):
        raise InternalPolicyError(f"git failed on the evaluator checkout: git {' '.join(args[:2])}") from exc


def _git(source: Path, *args: str, **kwargs: Any) -> subprocess.CompletedProcess[Any]:
    # A diff names its base, the enforced policy's pinned commit (`base=policy.commit`), never
    # the closed public lane's.
    try:
        return pp._git(source, *args, **kwargs)
    except pp.PreflightError as exc:
        _infrastructure(exc, args)
        raise


def _execute_git(source: Path, *args: str, **kwargs: Any) -> subprocess.CompletedProcess[Any]:
    try:
        return pp._execute_git(source, *args, **kwargs)
    except pp.PreflightError as exc:
        _infrastructure(exc, args)
        raise


@dataclass(frozen=True)
class InternalSourcePolicy:
    policy_id: str
    sha256: str
    repository: str
    commit: str
    tree: str
    base_blobs: dict[str, str]
    protected_regions: dict[str, tuple[tuple[int, int], ...]]
    max_patch_bytes: int


def render_policy(document: dict[str, Any]) -> bytes:
    return (json.dumps(document, sort_keys=True, indent=1, ensure_ascii=True) + "\n").encode("ascii")


def in_surface(path: str) -> bool:
    return path in MANIFESTS or (
        path.startswith(SURFACE_ROOTS) and path.endswith(".rs")
        and not any(path == item or (item.endswith("/") and path.startswith(item))
                    for item in EXCLUDED)
    )


def in_new_file_surface(path: str) -> bool:
    """Where a patch may add a file: a .rs path under a directory root, never a bin target."""
    parts = path.split("/")
    return (in_surface(path) and path not in MANIFESTS and "/bin/" not in path
            and any(root.endswith("/") and path.startswith(root) for root in SURFACE_ROOTS)
            and all(part and part not in {".", ".."} for part in parts)
            and re.fullmatch(r"[A-Za-z0-9_./-]+", path) is not None)


def derive_policy_document(
    source: Path, *, repository: str = BASE_REPOSITORY,
    commit: str = BASE_COMMIT, tree: str = BASE_TREE,
) -> dict[str, Any]:
    """Derive the surface from the pinned commit's Git objects, never a working tree."""
    def git(*args: str) -> str:
        return _execute_git(source, *args).stdout

    if git("rev-parse", f"{commit}^{{tree}}").strip() != tree:
        raise InternalPolicyError("checkout does not contain the pinned commit and tree")
    path_policy: dict[str, Any] = {}
    for row in git("ls-tree", "-r", "-z", commit, "--", *SURFACE_ROOTS, *MANIFESTS).split("\0"):
        if not row:
            continue
        meta, path = row.split("\t", 1)
        mode, kind, blob = meta.split()
        if not in_surface(path):
            continue
        if (mode, kind) != ("100644", "blob"):
            raise InternalPolicyError(f"surface entry is not a regular file: {path}")
        text = git("show", f"{commit}:{path}")
        if path in MANIFESTS:
            path_policy[path] = {"base_blob": blob, "protected_regions": []}
            continue
        # A crate root's inner attributes are frozen, so its gates cannot change; elsewhere an
        # inner cfg would gate tests the preflight cannot protect.
        if ((_inner_test_gates(text) and not is_crate_root(path))
                or pp._cfg_test_attribute_prefixes(text) is None):
            raise InternalPolicyError(f"base file has test gates the preflight cannot protect: {path}")
        path_policy[path] = {
            "base_blob": blob,
            "protected_regions": [list(region) for region in pp._cfg_test_regions(text)],
        }
    return {
        "schema": POLICY_SCHEMA,
        "policy_id": POLICY_ID,
        "upstream": {"repository": repository, "commit": commit, "tree": tree,
                     "toolchain": TOOLCHAIN},
        "surface": {"roots": list(SURFACE_ROOTS), "manifests": list(MANIFESTS),
                    "excluded": list(EXCLUDED), "file_count": len(path_policy)},
        "path_policy": path_policy,
        "max_patch_bytes": MAX_PATCH_BYTES,
        "rules": RULES,
        "truth_label": TRUTH_LABEL,
    }


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise InternalPolicyError(f"duplicate policy key: {key}")
        result[key] = value
    return result


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _regions(value: Any, path: str) -> tuple[tuple[int, int], ...]:
    regions: list[tuple[int, int]] = []
    if not isinstance(value, list):
        raise InternalPolicyError(f"protected regions are not a list: {path}")
    for item in value:
        if (not isinstance(item, list) or len(item) != 2
                or not all(_is_int(bound) for bound in item)
                or not 1 <= item[0] <= item[1]
                or (regions and item[0] <= regions[-1][1])):
            raise InternalPolicyError(f"protected regions are malformed: {path}")
        regions.append((item[0], item[1]))
    return tuple(regions)


def _validated(document: Any, digest: str) -> InternalSourcePolicy:
    keys = {"schema", "policy_id", "upstream", "surface", "path_policy",
            "max_patch_bytes", "rules", "truth_label"}
    if not isinstance(document, dict) or set(document) != keys:
        raise InternalPolicyError("internal source policy has unexpected keys")
    upstream, paths = document["upstream"], document["path_policy"]
    if (document["schema"] != POLICY_SCHEMA or document["truth_label"] != TRUTH_LABEL
            or document["rules"] != RULES
            or not isinstance(document["policy_id"], str)
            or re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,63}", document["policy_id"]) is None
            or not _is_int(document["max_patch_bytes"])
            or not 1 <= document["max_patch_bytes"] <= MAX_PATCH_BYTES):
        raise InternalPolicyError("internal source policy header does not match the enforced rules")
    if (not isinstance(upstream, dict)
            or set(upstream) != {"repository", "commit", "tree", "toolchain"}
            or not isinstance(upstream["repository"], str)
            or not all(isinstance(upstream[k], str) and _HEX40.fullmatch(upstream[k])
                       for k in ("commit", "tree"))
            or upstream["toolchain"] != TOOLCHAIN):
        raise InternalPolicyError("internal source policy upstream pin is malformed")
    if not isinstance(paths, dict) or not paths or len(paths) > MAX_SURFACE_FILES or document["surface"] != {
        "roots": list(SURFACE_ROOTS), "manifests": list(MANIFESTS), "excluded": list(EXCLUDED),
        "file_count": len(paths),
    }:
        raise InternalPolicyError("internal source policy surface is malformed")
    base_blobs: dict[str, str] = {}
    regions: dict[str, tuple[tuple[int, int], ...]] = {}
    for path, entry in paths.items():
        if (not in_surface(path) or "//" in path or "/../" in path or "\\" in path
                or not isinstance(entry, dict)
                or set(entry) != {"base_blob", "protected_regions"}
                or not isinstance(entry["base_blob"], str)
                or _HEX40.fullmatch(entry["base_blob"]) is None):
            raise InternalPolicyError(f"internal source policy path entry is invalid: {path}")
        base_blobs[path] = entry["base_blob"]
        regions[path] = _regions(entry["protected_regions"], path)
    return InternalSourcePolicy(
        policy_id=document["policy_id"], sha256=digest,
        repository=upstream["repository"], commit=upstream["commit"], tree=upstream["tree"],
        base_blobs=base_blobs, protected_regions=regions,
        max_patch_bytes=document["max_patch_bytes"],
    )


def load_internal_policy(
    path: Path = POLICY_FILE, *, expected_sha256: str = POLICY_SHA256,
) -> InternalSourcePolicy:
    """Load the pinned policy; any drift in bytes, form, or rules fails closed."""
    raw = path.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if digest != expected_sha256:
        raise InternalPolicyError("internal source policy bytes do not match the pinned digest")
    try:
        document = json.loads(raw, object_pairs_hook=_unique_object)
    except ValueError as exc:
        raise InternalPolicyError("internal source policy is not valid JSON") from exc
    if render_policy(document) != raw:
        raise InternalPolicyError("internal source policy is not in canonical form")
    return _validated(document, digest)


def _checked_source(source: Path, policy: InternalSourcePolicy) -> Path:
    # Every check below reads the policy's own pin, which need not be the closed public lane's.
    source = source.expanduser().absolute()
    if source.is_symlink() or not source.is_dir() or source.resolve() != source:
        pp._fail("SOURCE_IDENTITY_INVALID", "SOURCE_IDENTITY",
                 "Source must be a regular absolute directory without symlink components.",
                 f"Use the absolute path to a regular checkout of {policy.repository}.")
    pp._check_checkout_identity(source, policy.commit, policy.tree, policy.repository,
                                "internal policy's pinned base", git=_git)
    git_dir = Path(_git(source, "rev-parse", "--git-dir").stdout.strip())
    if not git_dir.is_absolute():
        git_dir = source / git_dir
    if (git_dir / "objects" / "info" / "alternates").exists():
        pp._fail("SOURCE_IDENTITY_INVALID", "GIT_OBJECTS",
                 "Alternate Git object databases are not accepted.",
                 "Use a normal standalone clone of the pinned repository.")
    if _git(source, "diff", "--cached", "--quiet", check=False, base=policy.commit).returncode != 0:
        pp._fail("SOURCE_INDEX_DIRTY", "CLEAN_INDEX", "The Git index contains staged changes.",
                 "Unstage the candidate edits and keep them in the working tree.")
    untracked = _git(source, "ls-files", "--others", "--exclude-standard").stdout.splitlines()
    outside = [path for path in untracked if not in_new_file_surface(path)]
    if outside:
        pp._fail("SOURCE_UNTRACKED_FILES", "NO_UNTRACKED_FILES",
                 "The checkout contains an untracked file outside the editable roots.",
                 "Remove it, or add new .rs files only under the policy's directory roots.",
                 outside[0])
    return source


def _changed_paths(source: Path, policy: InternalSourcePolicy) -> list[str]:
    # `git diff HEAD` reports absent skip-worktree entries as deletions after
    # `git apply` in the private sparse clone. Status distinguishes those
    # deliberately excluded files from actual worktree edits.
    raw = _git(source, "status", "--porcelain=v1", "-z", "--untracked-files=all",
               binary=True).stdout
    fields = [field for field in raw.split(b"\0") if field]
    statuses: list[tuple[str, str]] = []
    for field in fields:
        try:
            if len(field) < 4 or field[2:3] != b" ":
                raise ValueError("malformed status entry")
            statuses.append((field[:2].decode("ascii"), field[3:].decode("utf-8")))
        except UnicodeError:
            pp._fail("PATCH_INVALID", "CANONICAL_PATCH", "Git returned an invalid changed-path record.",
                     "Recreate the checkout and keep only ordinary text modifications.")
        except ValueError:
            pp._fail("PATCH_INVALID", "CANONICAL_PATCH", "Git returned an incomplete changed-path record.",
                     "Recreate the checkout and keep only ordinary text modifications.")
    if not statuses:
        pp._fail("INERT_PATCH_EMPTY", "NONEMPTY_PATCH", "No candidate edits were found.",
                 "Edit a file the internal source policy lists, then retry.")
    for status, path in statuses:
        if not ((status == " M" and path in policy.base_blobs)
                or (status == "??" and path not in policy.base_blobs and in_new_file_surface(path))):
            pp._fail("EDIT_SURFACE_VIOLATION", "ALLOWED_PATHS",
                     f"Changed path is outside the internal edit surface or changes file identity: {path}",
                     _EDIT_REPAIR, path)
        target = source / path
        if target.is_symlink() or not target.is_file() or target.stat().st_mode & 0o111:
            pp._fail("EDIT_SURFACE_VIOLATION", "REGULAR_FILE_ONLY",
                     f"Changed path is not a non-executable regular file: {path}",
                     "Restore the file mode and submit only ordinary text edits.", path)
    changed = sorted(path for _status, path in statuses)
    modified = [path for path in changed if path in policy.base_blobs]
    if modified and _git(source, "diff", "--no-renames", "--summary", "HEAD", "--",
                         *modified, base=policy.commit).stdout.strip():
        pp._fail("EDIT_SURFACE_VIOLATION", "REGULAR_FILE_ONLY",
                 "The patch changes a file mode or file identity.",
                 "Restore the original file mode and submit content edits only.")
    return changed


def _new_file_diff(source: Path, policy: InternalSourcePolicy, path: str, *options: str) -> bytes:
    """A new file's diff: the file against an empty base."""
    return _git(source, "diff", "--no-index", *options, "--", "/dev/null", path,
                check=False, binary=True, base=policy.commit).stdout


def _listed_diff(source: Path, policy: InternalSourcePolicy, changed: list[str],
                 *options: str) -> bytes:
    """One git diff of every listed (not new) changed file against the pinned base.

    Each isolated diff rebuilds a private index of the whole tree, so one call for all
    listed files costs one rebuild instead of one per file.
    """
    listed = [path for path in changed if path in policy.base_blobs]
    if not listed:
        return b""
    return _git(source, "diff", *options, "HEAD", "--", *listed, check=False, binary=True,
                base=policy.commit).stdout


_FILE_BLOCK = re.compile(rb"(?m)^(?=diff --git a/)")


def _blocks_by_path(diff: bytes) -> dict[str, bytes]:
    """Split a multi-file git diff into its per-file blocks; body lines never start a block."""
    blocks: dict[str, bytes] = {}
    for block in _FILE_BLOCK.split(diff):
        if not block:
            continue
        header = re.fullmatch(r"diff --git a/(\S+) b/(\S+)",
                              block.split(b"\n", 1)[0].decode("utf-8", errors="replace"))
        if header is None or header[1] != header[2] or header[1] in blocks:
            raise InternalPolicyError("git diff output is not one block per file")
        blocks[header[1]] = block
    return blocks


def _derived_patch(source: Path, policy: InternalSourcePolicy, changed: list[str]) -> bytes:
    """The canonical patch: every changed file's block, in path order (as one git diff prints)."""
    options = ("--binary", "--no-ext-diff", "--no-renames", "--full-index")
    listed = _blocks_by_path(_listed_diff(source, policy, changed, *options))
    return b"".join(listed.get(path, b"") if path in policy.base_blobs
                    else _new_file_diff(source, policy, path, *options) for path in changed)


def _whitespace_failure(detail: str, changed: list[str]) -> None:
    match = re.fullmatch(r"(.+?):(\d+): (.+)", detail)
    if match and match[1] in changed:
        column = 1 if match[3] == "leftover conflict marker" else None
        pp._fail("PATCH_WHITESPACE_ERROR", "DIFF_CHECK", match[3],
                 "Resolve the conflict or whitespace error at this location.",
                 match[1], int(match[2]), column)
    pp._fail("PATCH_WHITESPACE_ERROR", "DIFF_CHECK", detail, "Fix the reported whitespace error.")


def _canonical_patch(source: Path, policy: InternalSourcePolicy,
                     changed: list[str]) -> tuple[bytes, str]:
    checks = [_listed_diff(source, policy, changed, "--check")] + [
        _new_file_diff(source, policy, path, "--check") for path in changed if path not in policy.base_blobs]
    for output in checks:
        detail = output.decode("utf-8", errors="replace").split("\n")[0]
        if detail:
            _whitespace_failure(detail, changed)
    patch = _derived_patch(source, policy, changed)
    if not patch or len(patch) > policy.max_patch_bytes or b"GIT binary patch" in patch:
        reason = "TRANSPORT_LIMIT_EXCEEDED" if len(patch) > policy.max_patch_bytes else "PATCH_INVALID"
        pp._fail(reason, "CANONICAL_PATCH", "Patch is empty, binary, or exceeds the internal byte limit.",
                 f"Keep a nonempty text-only patch under {policy.max_patch_bytes // 1024} KiB.")
    try:
        text = patch.decode("utf-8")
    except UnicodeDecodeError:
        pp._fail("PATCH_INVALID", "UTF8_PATCH", "Patch is not canonical UTF-8 text.",
                 "Submit UTF-8 Rust source changes only.")
    if "\r" in text:
        pp._fail("PATCH_INVALID", "CANONICAL_PATCH", "The patch contains a carriage return.",
                 "Remove carriage returns from the changed source.")
    if "\\ No newline at end of file" in text:
        pp._fail("PATCH_INVALID", "CANONICAL_PATCH",
                 "Every changed source file must retain its final newline.",
                 "Restore the final newline in each changed Rust source file.")
    return patch, text


def _excess(rule: str, path: str, base: list[tuple[str, int, int]],
            current: list[tuple[str, int, int]], changed_lines: set[int],
            message: str, repair: str) -> list[pp.Violation]:
    """Report net-new tokens per file, preferring those on changed lines."""
    excess = len(current) - len(base)
    if excess <= 0:
        return []
    reported = [item for item in current if item[1] in changed_lines][:excess]
    for item in current:
        if len(reported) >= excess:
            break
        if item not in reported:
            reported.append(item)
    return [pp.Violation(rule, path, line, column, message.format(token=token), repair)
            for token, line, column in reported]


_MANIFEST_LINE = re.compile(
    r"\s*(?:#.*)?"
    r"|[A-Za-z0-9_-]+\.workspace\s*=\s*true\s*"
    r"|[A-Za-z0-9_-]+\s*=\s*\{\s*workspace\s*=\s*true(?:\s*,\s*(?:features\s*=\s*\[[A-Za-z0-9_\-/\"', ]*\]"
    r"|default-features\s*=\s*(?:true|false)|optional\s*=\s*true))*\s*\}\s*"
    r"|[A-Za-z0-9_-]+\s*=\s*\[[A-Za-z0-9_\-/?\"', ]*\]\s*")
_LOCK_DEPENDENCIES = re.compile(r"^dependencies = \[\n(?:.*\n)*?\]\n", re.MULTILINE)


def _frozen_violation(base: list[tuple[str, int, int]],
                      current: list[tuple[str, int, int]]) -> tuple[int, int] | None:
    """Where a frozen sequence of constructs first differs from its base (by text), or None."""
    if [item[0] for item in base] == [item[0] for item in current]:
        return None
    for index, item in enumerate(current):
        if index >= len(base) or item[0] != base[index][0]:
            return item[1], item[2]
    return (current[-1][1], current[-1][2]) if current else (1, 1)


def _manifest_violations(source: Path, path: str, patch_text: str) -> list[pp.Violation]:
    """A manifest edit adds workspace dependencies or features; Cargo.lock keeps its packages."""
    base = _git(source, "show", f"HEAD:{path}").stdout
    current = (source / path).read_text(encoding="utf-8", errors="strict")
    if path == "Cargo.lock":
        if _LOCK_DEPENDENCIES.sub("", base) != _LOCK_DEPENDENCIES.sub("", current):
            return [pp.Violation("LOCKED_PACKAGES_UNCHANGED", path, 1, 1,
                                 "Cargo.lock adds, removes or changes a package.",
                                 "Change only dependency lists; use packages already locked.")]
        return []
    violations = []
    for line in sorted(pp._changed_candidate_lines(patch_text, path)):
        text = current.split("\n")[line - 1]
        if not _MANIFEST_LINE.fullmatch(text):
            violations.append(pp.Violation(
                "WORKSPACE_DEPENDENCIES_ONLY", path, line, 1,
                "An added manifest line is not a workspace dependency or a feature list.",
                "Add dependencies as `name.workspace = true` from the workspace's own list."))
    return violations


def _first_new(current: list[tuple[int, int]], base: list[tuple[int, int]]) -> tuple[int, int]:
    return next((spot for spot in current if spot not in base), current[-1])


def _foreign_violations(path: str, base: str, current: str) -> list[pp.Violation]:
    """FFI stays as pinned: the extern blocks byte for byte, no new `extern` in code or strings,
    none inside a macro, the file that uses paste unchanged and no file starting to."""
    violations: list[pp.Violation] = []
    repair = "Remove the new extern; call existing Rust or the foreign declarations already there."
    frozen = _frozen_violation(foreign_blocks(base), foreign_blocks(current))
    if frozen is not None:
        violations.append(pp.Violation(
            "FOREIGN_ITEMS_FROZEN", path, frozen[0], frozen[1],
            "Foreign (extern) blocks are frozen: a patch adds, drops or changes no FFI declaration.",
            "Restore the extern blocks; call existing Rust or the declarations already there."))
    found, pinned = externs(current), externs(base)
    if len(found) > len(pinned):
        violations.append(pp.Violation(
            "FOREIGN_ITEMS_FROZEN", path, *_first_new(found, pinned),
            "A patch adds no `extern`, in code or in a string: a macro can make any of them, "
            "`extern crate` and `extern \"C\" fn` included, into a foreign block.", repair))
    found, pinned = macro_externs(current), macro_externs(base)
    if len(found) > len(pinned):
        violations.append(pp.Violation(
            "FOREIGN_ITEMS_FROZEN", path, *_first_new(found, pinned),
            "No `extern` goes inside a macro's input or body, where an arm could rewrite it into "
            "a new foreign block.", "Leave the extern outside every macro, as pinned."))
    if current != base and (_PASTE.search(_code(base)) or _PASTE.search(_code(current))):
        line = next((number for number, (old, new) in
                     enumerate(zip(base.split("\n"), current.split("\n")), 1) if old != new),
                    min(base.count("\n"), current.count("\n")) + 1)
        violations.append(pp.Violation(
            "FOREIGN_ITEMS_FROZEN", path, line, 1,
            "paste joins pieces into one identifier, `extern` among them: the file that uses it "
            "stays as pinned, and no file starts to.",
            "Restore the file, or make the change in a file that does not use paste."))
    return violations


def _file_violations(source: Path, policy: InternalSourcePolicy, path: str,
                     patch_text: str, zero_context: str) -> list[pp.Violation]:
    if path in MANIFESTS:
        return _manifest_violations(source, path, patch_text)
    if path.startswith(PROC_MACRO_ROOTS):
        return [pp.Violation(
            "PROC_MACRO_CRATES_FROZEN", path, 1, 1,
            "A proc-macro crate runs inside the compiler and writes code the policy cannot read: "
            "a patch leaves air-utils-derive and cairo-serialize-derive as pinned.",
            "Restore the file; change the code the derives are used on instead.")]
    new = path not in policy.base_blobs
    base = "" if new else _git(source, "show", f"HEAD:{path}").stdout
    current = (source / path).read_text(encoding="utf-8", errors="strict")
    regions = pp._cfg_test_regions(base)
    if not new and tuple(regions) != policy.protected_regions[path]:
        raise InternalPolicyError(f"protected regions in the policy do not match the pinned tree: {path}")
    violations: list[pp.Violation] = []
    if is_crate_root(path):
        frozen = _frozen_violation(inner_attributes(base), inner_attributes(current))
        if frozen is not None:
            violations.append(pp.Violation(
                "CRATE_ATTRIBUTES_FROZEN", path, frozen[0], frozen[1],
                "A crate root's inner attributes are frozen: a patch adds, drops or changes none.",
                "Restore the crate root's #![...] attributes and edit its items only."))
    else:
        inner = _inner_test_gates(current)
        if inner:
            _token, line, column = inner[0]
            violations.append(pp.Violation(
                "PROTECTED_CFG_TEST_REGION", path, line, column,
                "An inner cfg/cfg_attr attribute can disable the enclosing module's owned tests.",
                "Remove the inner gating attribute; preserve evaluator-owned test discovery."))
    violations += _foreign_violations(path, base, current)
    changed_lines = pp._changed_candidate_lines(patch_text, path)
    violations += _excess(
        "ZERO_NET_NEW_EXECUTABLE_TOKENS", path, counted_executable_tokens(base, path),
        counted_executable_tokens(current, path), changed_lines,
        "Added executable `{token}`; outside Stwo's SIMD backend the internal policy allows zero "
        "net-new tokens, except `unsafe {{ X::uninitialized(n) }}` with a plain argument.",
        "Move the unsafe code into crates/stwo/src/prover/backend/simd/, or use safe APIs.")
    violations += _excess(
        "ZERO_NET_NEW_DETACHED_EXECUTION_IDENTIFIERS", path,
        pp._detached_execution_tokens(base), pp._detached_execution_tokens(current), changed_lines,
        "Added executable `{token}`; deferred work could escape the timed interval.",
        "Use joined parallel work that completes before the optimized function returns.")
    if any(current > pinned for current, pinned in
           zip(build_input_counts(current), build_input_counts(base))):
        violations.append(pp.Violation(
            "ZERO_NET_NEW_COMPILE_INPUTS", path, 1, 1,
            "The file gains a compile-time or host input (include!, env!, #[path], link, "
            "std::fs/process/os/env/net, File/Command, libc, a std alias, or an over-nested use tree); "
            "the build would reject it.",
            "Remove the added input; the pinned file's own uses may stay."))
    base_prefixes = pp._cfg_test_attribute_prefixes(base)
    current_prefixes = pp._cfg_test_attribute_prefixes(current, len(base_prefixes or []))
    if base_prefixes is None or current_prefixes is None or (
        [item[0] for item in base_prefixes] != [item[0] for item in current_prefixes]
    ):
        changed = next((item for index, item in enumerate(current_prefixes or [])
                        if index >= len(base_prefixes or [])
                        or item[0] != (base_prefixes or [])[index][0]), ("", 1, 1))
        violations.append(pp.Violation(
            "PROTECTED_CFG_TEST_REGION", path, changed[1], changed[2],
            "An added or changed attribute controls an evaluator-owned test module.",
            "Restore the test module's attached attributes and edit production code only."))
    for start, end in pp._hunk_ranges(zero_context, path):
        if any(start <= region_end and end >= region_start for region_start, region_end in regions):
            violations.append(pp.Violation(
                "PROTECTED_CFG_TEST_REGION", path, start, 1,
                "The patch touches an evaluator-owned #[cfg(test)] region.",
                "Restore the protected test region and edit production code only."))
    return violations


def _check_base_blobs(source: Path, policy: InternalSourcePolicy, changed: list[str]) -> None:
    changed = [path for path in changed if path in policy.base_blobs]
    listed = _git(source, "ls-tree", "-z", "HEAD", "--", *changed).stdout
    actual = {row.split("\t", 1)[1]: row.split("\t", 1)[0].split()[2]
              for row in listed.split("\0") if row}
    for path in changed:
        if actual.get(path) != policy.base_blobs[path]:
            raise InternalPolicyError(f"pinned tree blob does not match the policy: {path}")


def preflight_internal_source(
    source: Path, *, policy: InternalSourcePolicy,
) -> tuple[bytes, dict[str, Any]]:
    """Return canonical patch bytes only for a checkout that conforms to the policy.

    The invariants match the public preflight on a larger surface: exact pinned
    identity, clean index, no untracked files, modified regular files only, a
    bounded UTF-8 patch, zero net-new target_feature and detached-work tokens per
    file, zero net-new unsafe outside Stwo's SIMD backend (bar uninitialised-column
    calls), frozen crate-root attributes, FFI as pinned (extern blocks, no new
    `extern`, paste's file, the proc-macro crates), untouched cfg(test) regions,
    and no change while checking.
    """
    source = _checked_source(source, policy)
    changed = _changed_paths(source, policy)
    patch, patch_text = _canonical_patch(source, policy, changed)
    _check_base_blobs(source, policy, changed)
    zero_context = _listed_diff(source, policy, changed, "--unified=0", "--no-ext-diff",
                                "--no-renames").decode("utf-8", errors="replace")
    violations = [item for path in changed
                  for item in _file_violations(source, policy, path, patch_text, zero_context)]
    if violations:
        raise pp.PreflightError("EDIT_SURFACE_VIOLATION", violations)
    final_patch = _derived_patch(source, policy, changed)
    untracked = _git(source, "ls-files", "--others", "--exclude-standard").stdout.splitlines()
    if (_git(source, "diff", "--cached", "--quiet", check=False, base=policy.commit).returncode != 0
            or sorted(untracked) != [path for path in changed if path not in policy.base_blobs]
            or final_patch != patch):
        pp._fail("SOURCE_MUTATED_DURING_PREFLIGHT", "STABLE_SOURCE",
                 "The checkout changed while its candidate patch was being validated.",
                 "Stop concurrent edits and retry from the same pinned checkout.")
    body = {
        "schema": RECEIPT_SCHEMA,
        "status": "PASS",
        "truth_label": RECEIPT_TRUTH_LABEL,
        "reason_code": "INTERNAL_PREFLIGHT_PASSED",
        "source_policy_id": policy.policy_id,
        "source_policy_sha256": policy.sha256,
        "source_map_digest": source_map_digest(policy),
        "base_commit": policy.commit,
        "base_tree": policy.tree,
        "patch_digest": hashlib.sha256(patch).hexdigest(),
        "patch_size": len(patch),
        "changed_paths": changed,
        "checks": [{"name": name, "outcome": "passed"} for name in (
            "source-identity", "canonical-patch", "edit-surface", "base-blobs",
            "zero-net-new-executable-tokens", "zero-net-new-detached-work",
            "zero-net-new-compile-inputs", "frozen-crate-attributes", "frozen-foreign-items",
            "protected-test-regions")],
    }
    return patch, {**body,
                   "receipt_digest": hashlib.sha256(pp.canonical_json_bytes(body)).hexdigest()}


_FILE_HEADER = re.compile(r"diff --git a/(\S+) b/(\S+)")
_INDEX_LINE = re.compile(r"index ([0-9a-f]{40})\.\.[0-9a-f]{40} 100644")
_NEW_INDEX_LINE = re.compile(r"index 0{40}\.\.[0-9a-f]{40}")
_HUNK_HEADER = re.compile(r"@@ -\d+(?:,(\d+))? \+\d+(?:,(\d+))? @@(?: .*)?")


def _declared_paths(patch: bytes, policy: InternalSourcePolicy) -> list[str]:
    """Parse stored bytes strictly before any write.

    Only ordinary content edits of listed files, each against the policy's base
    blob, and ordinary new .rs files under the directory roots get through, so git
    apply cannot delete, rename, re-mode, binary-write, or write outside the surface. Hunk line counts are enforced, so no removed line can
    pose as a header.
    """
    def invalid(message: str) -> None:
        pp._fail("PATCH_INVALID", "CANONICAL_PATCH", message,
                 "Upload the exact diff produced by the internal preflight.")

    try:
        text = patch.decode("utf-8")
    except UnicodeDecodeError:
        invalid("Stored patch is not UTF-8 text.")
    if not text.endswith("\n") or "\r" in text or "\0" in text:
        invalid("Stored patch is not canonical LF text.")
    lines, paths, cursor = text[:-1].split("\n"), [], 0
    while cursor < len(lines):
        header = _FILE_HEADER.fullmatch(lines[cursor])
        if header is None or header[1] != header[2]:
            invalid("Stored patch has an unexpected file header.")
        path = header[1]
        if path in policy.base_blobs:
            index = _INDEX_LINE.fullmatch(lines[cursor + 1] if cursor + 1 < len(lines) else "")
            if (index is None or index[1] != policy.base_blobs[path] or (paths and path <= paths[-1])
                    or lines[cursor + 2:cursor + 4] != [f"--- a/{path}", f"+++ b/{path}"]):
                invalid(f"Stored patch is not an ordinary edit of the pinned base of {path}.")
            cursor += 4
        elif in_new_file_surface(path):
            if (lines[cursor + 1:cursor + 2] != ["new file mode 100644"]
                    or _NEW_INDEX_LINE.fullmatch(lines[cursor + 2] if cursor + 2 < len(lines) else "") is None
                    or (paths and path <= paths[-1])
                    or lines[cursor + 3:cursor + 5] != ["--- /dev/null", f"+++ b/{path}"]):
                invalid(f"Stored patch is not an ordinary new file at {path}.")
            cursor += 5
        else:
            pp._fail("EDIT_SURFACE_VIOLATION", "ALLOWED_PATHS",
                     f"Changed path is outside the internal edit surface: {path}", _EDIT_REPAIR, path)
        hunks = 0
        while cursor < len(lines) and lines[cursor].startswith("@@ "):
            counts = _HUNK_HEADER.fullmatch(lines[cursor])
            if counts is None:
                invalid("Stored patch has a malformed hunk header.")
            old, new = int(counts[1] or 1), int(counts[2] or 1)
            cursor += 1
            while old or new:
                marker = lines[cursor][:1] if cursor < len(lines) else ""
                if marker == " " and old and new:
                    old, new = old - 1, new - 1
                elif marker == "-" and old:
                    old -= 1
                elif marker == "+" and new:
                    new -= 1
                else:
                    invalid("Stored patch hunk does not match its line counts.")
                cursor += 1
            hunks += 1
        if not hunks:
            invalid(f"Stored patch has no hunks for {path}.")
        paths.append(path)
    if not paths:
        invalid("Stored patch declares no files.")
    return paths


def _checkout_status(source: Path) -> bytes:
    return _execute_git(source, "status", "--porcelain=v1", "-z", "--untracked-files=all",
                        binary=True).stdout


def apply_internal_patch(
    patch: bytes, source: Path, *, policy: InternalSourcePolicy, expected_sha256: str,
) -> tuple[bytes, dict[str, Any]]:
    """Apply stored patch bytes to a clean evaluator checkout, then preflight them.

    The bytes must hash to the digest recorded at intake and parse as ordinary
    edits of listed files before anything is written. After applying, they must
    equal the canonical diff the preflight derives, so the evaluator builds
    exactly what was stored. Any failure restores the touched files and requires
    the checkout to be clean again.
    """
    if not isinstance(patch, bytes) or not patch or len(patch) > policy.max_patch_bytes:
        pp._fail("TRANSPORT_LIMIT_EXCEEDED" if isinstance(patch, bytes) and patch else "PATCH_INVALID",
                 "CANONICAL_PATCH", "Stored patch is empty or exceeds the internal byte limit.",
                 f"Keep a nonempty text-only patch under {policy.max_patch_bytes // 1024} KiB.")
    if hashlib.sha256(patch).hexdigest() != expected_sha256:
        raise InternalPolicyError("stored patch bytes do not match the digest recorded at intake")
    declared = _declared_paths(patch, policy)
    if _checkout_status(source):
        raise InternalPolicyError("evaluator checkout is not clean before applying a patch")
    try:
        with tempfile.TemporaryDirectory(prefix="pvfast-internal-patch-") as scratch:
            stored = Path(scratch) / "candidate.patch"
            stored.write_bytes(patch)
            applied = _execute_git(source, "apply", "--", str(stored), check=False)
        if applied.returncode != 0:
            pp._fail("PATCH_INVALID", "PATCH_APPLIES",
                     "The stored patch does not apply to the pinned checkout.",
                     "Regenerate the patch from an unmodified pinned checkout.")
        derived, receipt = preflight_internal_source(source, policy=policy)
        if derived != patch:
            pp._fail("PATCH_INVALID", "CANONICAL_PATCH",
                     "The stored patch is not the canonical diff of its own edits.",
                     "Upload the exact diff produced by the internal preflight.")
        return derived, receipt
    except BaseException as exc:
        try:
            listed = [path for path in declared if path in policy.base_blobs]
            if listed:
                _execute_git(source, "checkout", "HEAD", "--", *listed)
            for path in declared:
                if path not in policy.base_blobs and (source / path).is_file():
                    (source / path).unlink()
            restored = not _checkout_status(source)
        except (InternalPolicyError, pp.PreflightError):
            restored = False
        if not restored:
            raise InternalPolicyError("evaluator checkout was not clean after a rejected patch") from exc
        raise


def failure_report(exc: pp.PreflightError, *, policy: InternalSourcePolicy) -> dict[str, Any]:
    """Report a candidate fault. InternalPolicyError is infrastructure and never reaches here."""
    return {
        "schema": RECEIPT_SCHEMA,
        "status": "FAILED",
        "truth_label": RECEIPT_TRUTH_LABEL,
        "reason_code": exc.reason_code,
        "source_policy_id": policy.policy_id,
        "source_policy_sha256": policy.sha256,
        "base_commit": policy.commit,
        "base_tree": policy.tree,
        "violations": [violation.as_dict() for violation in exc.violations],
    }

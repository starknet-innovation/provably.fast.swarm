"""Which files a Falcon patch may touch, read from `git apply`'s own view of the patch."""
from __future__ import annotations

import fnmatch
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

MAX_PATCH_BYTES = 262_144
ALLOWED = ("crates/falcon_1024/src/*.cairo", "crates/falcon_1024/src/**/*.cairo",
           "crates/ntt/src/*.cairo", "crates/ntt/src/**/*.cairo")
FORBIDDEN = ("crates/falcon_1024/src/fixtures.cairo", "crates/falcon_1024/src/fixtures/*")


@dataclass(frozen=True)
class PolicyResult:
    ok: bool
    reason: str
    paths: tuple[str, ...] = ()


def _allowed(path: str) -> bool:
    if path.startswith("/") or ".." in Path(path).parts:
        return False
    if any(fnmatch.fnmatchcase(path, pattern) for pattern in FORBIDDEN):
        return False
    return any(fnmatch.fnmatchcase(path, pattern) for pattern in ALLOWED)


def check(patch: bytes, tree: Path) -> PolicyResult:
    """Refuse oversized, binary, deleting, mode-changing, symlink or out-of-surface patches."""
    if not patch.strip():
        return PolicyResult(True, "EMPTY")
    if len(patch) > MAX_PATCH_BYTES:
        return PolicyResult(False, "PATCH_TOO_LARGE")
    if b"\0" in patch or b"GIT binary patch" in patch:
        return PolicyResult(False, "PATCH_BINARY")
    numstat = subprocess.run(["git", "apply", "--numstat", "-z", "-"], input=patch, cwd=tree,
                             capture_output=True, timeout=60)
    summary = subprocess.run(["git", "apply", "--summary", "-"], input=patch, cwd=tree,
                             capture_output=True, timeout=60)
    if numstat.returncode or summary.returncode:
        return PolicyResult(False, "PATCH_UNREADABLE")
    fields = [f for f in numstat.stdout.decode("utf-8", "replace").split("\0") if f]
    paths: list[str] = []
    for field in fields:
        parts = field.split("\t")
        if len(parts) == 3 and parts[2]:
            paths.append(parts[2])
        elif len(parts) == 3:
            continue  # a rename: the next two fields are its source and destination
        else:
            paths.append(field)
    if any(line.strip().startswith(("mode change", "rename", "copy", "delete mode"))
           or " mode 120000 " in line or " mode 100755 " in line
           for line in summary.stdout.decode("utf-8", "replace").splitlines()):
        return PolicyResult(False, "PATCH_MODE_OR_RENAME")
    if not paths:
        return PolicyResult(False, "PATCH_UNREADABLE")
    outside = [p for p in paths if not _allowed(p)]
    if outside:
        return PolicyResult(False, "PATCH_OUTSIDE_SURFACE", tuple(outside))
    return PolicyResult(True, "OK", tuple(paths))


def _code(text: str) -> str:
    """The text without its comments, keeping string literals whole, so a comment can neither hide
    an attribute nor split one."""
    out: list[str] = []
    i, n = 0, len(text)
    while i < n:
        if text[i] in "\"'":
            j = i + 1
            while j < n and text[j] != text[i]:
                j += 2 if text[j] == "\\" else 1
            out.append(text[i:j + 1])
            i = j + 1
        elif text.startswith("//", i):
            end = text.find("\n", i)
            i = n if end < 0 else end
        else:
            out.append(text[i])
            i += 1
    return "".join(out)


def _code_no_strings(text: str) -> str:
    """The text without comments or string/shortstring literal contents."""
    out: list[str] = []
    i, n = 0, len(text)
    while i < n:
        if text[i] in "\"'":
            j = i + 1
            while j < n and text[j] != text[i]:
                j += 2 if text[j] == "\\" else 1
            out.append(" ")
            i = j + 1
        elif text.startswith("//", i):
            end = text.find("\n", i)
            i = n if end < 0 else end
        else:
            out.append(text[i])
            i += 1
    return "".join(out)


_CFG_CALL = re.compile(r"(?<![A-Za-z0-9_])cfg\(")
_FORBIDDEN_SYSCALL_IDENT = re.compile(
    r"\b(?:"
    r"get_execution_info(?:_v\d+)?(?:_syscall)?"
    r"|get_tx_info"
    r"|get_block_info"
    r"|get_caller_address"
    r"|get_contract_address"
    r"|get_block_number"
    r"|get_block_timestamp"
    r"|get_sequencer_address"
    r"|get_block_hash(?:_syscall)?"
    r"|get_class_hash_at(?:_syscall)?"
    r"|storage_read(?:_syscall)?"
    r"|storage_write(?:_syscall)?"
    r"|storage_address_from_base_and_offset"
    r"|storage_base_address_from_felt252"
    r"|StorageBaseAddress"
    r"|StorageAddress"
    r"|ContractAddress"
    r"|ClassHash"
    r"|EthAddress"
    r"|[A-Za-z0-9_]*Dispatcher(?:Trait)?"
    r"|call_contract(?:_syscall)?"
    r"|library_call(?:_syscall)?"
    r"|deploy_syscall"
    r"|replace_class(?:_syscall)?"
    r"|emit_event(?:_syscall)?"
    r"|send_message_to_l1(?:_syscall)?"
    r"|meta_tx_v0(?:_syscall)?"
    r"|cheatcode"
    r"|snforge_std"
    r")\b"
)
_FORBIDDEN_STARKNET_PATH = re.compile(
    r"\b(?:starknet::(?:info|storage|storage_access|testing|interface|contract|component|embeddable|account|contract_address|class_hash|eth_address|event)\b"
    r"|core::testing\b"
    r"|starknet::\*"
    r"|syscalls::\*"
    r"|syscalls::(?!(?:keccak_syscall|sha256_process_block_syscall|secp256(?:r1|k1)_[a-z0-9_]+_syscall)\b)[A-Za-z0-9_]+)"
)


def forbidden_syscalls(tree: Path, paths: tuple[str, ...]) -> tuple[str, ...]:
    """Return changed files violating the pure-verifier syscall boundary.

    Security invariant: no changed file inside the pure verifier edit surface may reference
    Starknet execution-context (`get_execution_info*`, `get_tx_info`, `get_block_*`,
    `get_caller_address`, `get_contract_address`, `get_sequencer_address`, `get_class_hash_at*`),
    storage (`storage_read*`, `storage_write*`, `starknet::storage*`), contract-call/deploy/event
    (`call_contract*`, `library_call*`, `deploy_syscall`, `replace_class*`, `emit_event*`,
    `send_message_to_l1*`, `meta_tx_v0*`), wildcard (`starknet::*`, `syscalls::*`), or
    testing/cheatcode (`core::testing`, `starknet::testing`, `cheatcode`, `snforge_std`) symbols.
    Pure cryptographic syscalls (`starknet::secp256r1`, `starknet::secp256_trait`,
    `starknet::syscalls::keccak_syscall`, `starknet::SyscallResultTrait`) remain allowed.
    """
    flagged = []
    for path in paths:
        file = tree / path
        if not file.is_file():
            continue
        code = re.sub(r"\s*::\s*", "::", _code_no_strings(file.read_text("utf-8", "replace")))
        if _FORBIDDEN_SYSCALL_IDENT.search(code) or _FORBIDDEN_STARKNET_PATH.search(code):
            flagged.append(path)
    return tuple(flagged)


def conditional(tree: Path, paths: tuple[str, ...]) -> tuple[str, ...]:
    """The changed files that would compile differently under the test runner than in the account.

    Under snforge a dependency sees `cfg(target: 'test')` (and the account build does not), so such
    code could be scored while the account runs other code. `#[cfg(test)]` is the one form allowed:
    a dependency never sees `test`, so that code is in neither build."""
    flagged = []
    for path in paths:
        file = tree / path
        if not file.is_file():
            continue
        compact = re.sub(r"\s+", "", _code(file.read_text("utf-8", "replace")))
        if _CFG_CALL.search(compact.replace("#[cfg(test)]", "")):
            flagged.append(path)
    return tuple(flagged)


def apply(patch: bytes, tree: Path) -> bool:
    if not patch.strip():
        return True
    check_run = subprocess.run(["git", "apply", "--check", "--whitespace=nowarn", "-"],
                               input=patch, cwd=tree, capture_output=True, timeout=60)
    if check_run.returncode:
        return False
    done = subprocess.run(["git", "apply", "--whitespace=nowarn", "-"], input=patch, cwd=tree,
                          capture_output=True, timeout=60)
    return done.returncode == 0

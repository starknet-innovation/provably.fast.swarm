"""Public, non-executing preflight for a frozen Stwo candidate checkout."""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, NoReturn, Sequence
from urllib.parse import urlsplit, urlunsplit


SCHEMA = "provably.fast/public-preflight/v1"
UPSTREAM_REPOSITORY = "https://github.com/starkware-libs/proving.git"
UPSTREAM_COMMIT = "dd1787bc9748f0afbbede34f47f91bbef64f6f6d"
UPSTREAM_TREE = "22505ecee8195e1a3b0800b5b2724c9bc10d1c36"
IFFT_PATH = "crates/stwo/src/prover/backend/simd/fft/ifft.rs"
RFFT_PATH = "crates/stwo/src/prover/backend/simd/fft/rfft.rs"
FFT_MODULE_PATH = "crates/stwo/src/prover/backend/simd/fft/mod.rs"
M31_PATH = "crates/stwo/src/prover/backend/simd/m31.rs"
PUBLIC_POLICY_CONFIGS = {
    "stwo-simd-kernel-linux-x86-v1": {
        "policy_version": "stwo-simd-fft-public-policy-v3",
        "campaign_digest": "00f56afa78aa6ea49b5a687eda1ccbd1f383628817e3996241b04763f856a63f",
        "minimum_client_version": "1.4.0",
        "base_blobs": {
            IFFT_PATH: "998ce93d1ccbbb6e25875222ed844095ba0cc8c4",
            RFFT_PATH: "b522d7633f327e87e3bd6ada1bbe2713c6a4af60",
        },
        "protected_regions": {
            IFFT_PATH: [[528, 701]],
            RFFT_PATH: [[547, 723]],
        },
    },
    "stwo-simd-kernel-linux-x86-v2": {
        "policy_version": "stwo-simd-backend-public-policy-v4",
        "campaign_digest": "fcefde175fcd45ba5137ad5b177f521c4e44c823f2fd822c18cf7eccd3de1433",
        "minimum_client_version": "1.5.0",
        "base_blobs": {
            IFFT_PATH: "998ce93d1ccbbb6e25875222ed844095ba0cc8c4",
            RFFT_PATH: "b522d7633f327e87e3bd6ada1bbe2713c6a4af60",
            FFT_MODULE_PATH: "469ee98724df8ca97ec5c7a8040c6002f1645a07",
            M31_PATH: "4d662ccbebe3850af5ef6930641cb189f842870e",
        },
        "protected_regions": {
            IFFT_PATH: [[528, 701]],
            RFFT_PATH: [[547, 723]],
            FFT_MODULE_PATH: [],
            M31_PATH: [[634, 739]],
        },
    },
    "stwo-simd-kernel-linux-x86-v3": {
        "policy_version": "stwo-simd-backend-public-policy-v5",
        "campaign_digest": "6f37337a987e327548a6dad0a42636eb140e5c0da683ff7d46c5c01b743056cb",
        "minimum_client_version": "1.5.0",
        "base_blobs": {
            IFFT_PATH: "998ce93d1ccbbb6e25875222ed844095ba0cc8c4",
            RFFT_PATH: "b522d7633f327e87e3bd6ada1bbe2713c6a4af60",
            FFT_MODULE_PATH: "469ee98724df8ca97ec5c7a8040c6002f1645a07",
            M31_PATH: "4d662ccbebe3850af5ef6930641cb189f842870e",
        },
        "protected_regions": {
            IFFT_PATH: [[528, 701]],
            RFFT_PATH: [[547, 723]],
            FFT_MODULE_PATH: [],
            M31_PATH: [[634, 739]],
        },
    },
    "stwo-simd-kernel-linux-x86-v4": {
        "policy_version": "stwo-simd-backend-public-policy-v6",
        "campaign_digest": "494b19d596aed9d0a24872121768568c6e1786ca4e061faa91ca0cc37ed3b5b4",
        "minimum_client_version": "1.5.0",
        "forbid_new_detached_work": True,
        "base_blobs": {
            IFFT_PATH: "998ce93d1ccbbb6e25875222ed844095ba0cc8c4",
            RFFT_PATH: "b522d7633f327e87e3bd6ada1bbe2713c6a4af60",
            FFT_MODULE_PATH: "469ee98724df8ca97ec5c7a8040c6002f1645a07",
            M31_PATH: "4d662ccbebe3850af5ef6930641cb189f842870e",
        },
        "protected_regions": {
            IFFT_PATH: [[528, 701]],
            RFFT_PATH: [[547, 723]],
            FFT_MODULE_PATH: [],
            M31_PATH: [[634, 739]],
        },
    },
    "stwo-simd-kernel-linux-x86-v5": {
        # The participant contract is unchanged from v4. V5 changes only the
        # trusted evaluator's request-derived stdout containment budget.
        "policy_version": "stwo-simd-backend-public-policy-v6",
        "campaign_digest": "5167886bff40018960953e2209c2af82a1b722446754f0ddb8c43057dbb3ae02",
        "minimum_client_version": "1.5.0",
        "forbid_new_detached_work": True,
        "base_blobs": {
            IFFT_PATH: "998ce93d1ccbbb6e25875222ed844095ba0cc8c4",
            RFFT_PATH: "b522d7633f327e87e3bd6ada1bbe2713c6a4af60",
            FFT_MODULE_PATH: "469ee98724df8ca97ec5c7a8040c6002f1645a07",
            M31_PATH: "4d662ccbebe3850af5ef6930641cb189f842870e",
        },
        "protected_regions": {
            IFFT_PATH: [[528, 701]],
            RFFT_PATH: [[547, 723]],
            FFT_MODULE_PATH: [],
            M31_PATH: [[634, 739]],
        },
    },
}
# Staging the successor beside the active policy keeps v1 intake byte-identical.
# Activation changes this one selector only after the signed Linux calibration.
ACTIVE_PUBLIC_POLICY_ID = "stwo-simd-kernel-linux-x86-v1"
_ACTIVE_POLICY = PUBLIC_POLICY_CONFIGS[ACTIVE_PUBLIC_POLICY_ID]
POLICY_VERSION = _ACTIVE_POLICY["policy_version"]
CAMPAIGN_ID = ACTIVE_PUBLIC_POLICY_ID
CAMPAIGN_DIGEST = _ACTIVE_POLICY["campaign_digest"]
MIN_CLIENT_VERSION = _ACTIVE_POLICY["minimum_client_version"]
BASE_BLOBS = _ACTIVE_POLICY["base_blobs"]
ALLOWED_PATHS = tuple(BASE_BLOBS)
PROTECTED_REGIONS = _ACTIVE_POLICY["protected_regions"]
FORBID_NEW_DETACHED_WORK = bool(
    _ACTIVE_POLICY.get("forbid_new_detached_work", False)
)
MAX_PATCH_BYTES = 262_144
UNSAFE_TOKEN_RE = re.compile(r"unsafe|target_feature\s*\(")
DETACHED_WORK_TOKEN_RE = re.compile(
    r"(?<!\w)(?:r#)?(spawn|spawn_fifo|spawn_broadcast|spawn_unchecked|"
    r"build_global|build_scoped|pthread_create|fork|vfork|posix_spawn)(?!\w)"
)
HUNK_RE = re.compile(r"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@.*")
CHAR_LITERAL_RE = re.compile(
    r"'(?:[^'\\\r\n]|\\(?:[nrt0\\'\"]|x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]{1,6}\}))'"
)


def canonical_json_bytes(value: Any) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
            + "\n").encode("ascii")


def public_policy(campaign_id: str = ACTIVE_PUBLIC_POLICY_ID) -> dict[str, Any]:
    config = PUBLIC_POLICY_CONFIGS[campaign_id]
    base_blobs = config["base_blobs"]
    protected_regions = config["protected_regions"]
    body = {
        "schema_version": 1,
        "policy_version": config["policy_version"],
        "campaign_id": campaign_id,
        "campaign_digest": config["campaign_digest"],
        "upstream": {
            "repository": UPSTREAM_REPOSITORY,
            "commit": UPSTREAM_COMMIT,
            "tree": UPSTREAM_TREE,
        },
        "path_policy": {
            path: {
                "base_blob": base_blobs[path],
                "protected_regions": protected_regions[path],
            }
            for path in base_blobs
        },
        "max_patch_bytes": MAX_PATCH_BYTES,
        "minimum_client_version": config["minimum_client_version"],
        "rules": {
            "changed_file_status": "MODIFIED_REGULAR_FILE_ONLY",
            "unsafe_tokens": "ZERO_NET_NEW_EXECUTABLE_TOKENS",
            "protected_regions": "BASE_CFG_TEST_REGIONS",
            "token_patterns": [
                "unsafe",
                "target_feature(",
                *(
                    [
                        "spawn",
                        "spawn_fifo",
                        "spawn_broadcast",
                        "spawn_unchecked",
                        "build_global",
                        "build_scoped",
                        "pthread_create",
                        "fork",
                        "vfork",
                        "posix_spawn",
                    ]
                    if config.get("forbid_new_detached_work", False)
                    else []
                ),
            ],
            **(
                {
                    "detached_work": (
                        "ZERO_NET_NEW_DETACHED_EXECUTION_IDENTIFIERS"
                    )
                }
                if config.get("forbid_new_detached_work", False)
                else {}
            ),
        },
        "truth_label": "PUBLIC_STATIC_POLICY_NOT_AN_EVALUATION",
    }
    return {
        **body,
        "public_policy_digest": hashlib.sha256(canonical_json_bytes(body)).hexdigest(),
    }


PUBLIC_POLICY = public_policy()
STAGED_PUBLIC_POLICY = public_policy("stwo-simd-kernel-linux-x86-v5")


@dataclass(frozen=True)
class Violation:
    rule: str
    path: str | None
    line: int | None
    column: int | None
    message: str
    repair: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "rule": self.rule,
            "path": self.path,
            "line": self.line,
            "column": self.column,
            "message": self.message[:240],
            "repair": self.repair[:240],
        }


class PreflightError(RuntimeError):
    def __init__(self, reason_code: str, violations: Sequence[Violation]) -> None:
        super().__init__(violations[0].message if violations else reason_code)
        self.reason_code = reason_code
        self.violations = tuple(violations[:32])


def _normalize_repository_url(value: str) -> str:
    normalized = value.strip()
    if normalized.startswith("git@github.com:"):
        normalized = "https://github.com/" + normalized.removeprefix("git@github.com:")
    return normalized.removesuffix("/").removesuffix(".git")


def _git(source: Path, *args: str, binary: bool = False,
         check: bool = True, base: str | None = None) -> subprocess.CompletedProcess[Any]:
    """Git in the checkout; a diff reads against `base`, the pinned commit of the caller's lane:
    the internal source policy's own commit, or by default this lane's UPSTREAM_COMMIT."""
    if args and args[0] == "diff":
        return _isolated_diff(source, *args, binary=binary, check=check, base=base)
    return _execute_git(source, *args, binary=binary, check=check)


def _execute_git(source: Path, *args: str, binary: bool = False,
                 check: bool = True, trusted_metadata: tuple[Path, Path] | None = None
                 ) -> subprocess.CompletedProcess[Any]:
    command = [
        "git", "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false",
        "-c", "diff.external=", "-C", str(source), *args,
    ]
    environment = {
        "HOME": os.environ.get("HOME", "/tmp"),
        "LANG": "C", "LC_ALL": "C", "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_ATTR_NOSYSTEM": "1",
    }
    if trusted_metadata is not None:
        metadata, objects = trusted_metadata
        environment.update({"GIT_DIR": str(metadata), "GIT_WORK_TREE": str(source),
                            "GIT_OBJECT_DIRECTORY": str(objects)})
    try:
        return subprocess.run(
            command, stdin=subprocess.DEVNULL, capture_output=True,
            text=not binary, timeout=30, check=check, env=environment,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise PreflightError("SOURCE_IDENTITY_INVALID", [Violation(
            "SOURCE_IDENTITY", None, None, None,
            "The pinned Git checkout could not be inspected.",
            "Use a regular Git checkout at the campaign commit and rerun submit.",
        )]) from exc


def _isolated_diff(source: Path, *args: str, binary: bool, check: bool,
                   base: str | None = None) -> subprocess.CompletedProcess[Any]:
    # Git diff may run configured clean filters even with --no-ext-diff. Read
    # candidate content using private metadata with no repository/global config,
    # info attributes, replacement refs, hooks, or filter commands.
    base = base or UPSTREAM_COMMIT
    paths = []
    for kind in ("index", "objects"):
        value = Path(_git(source, "rev-parse", "--git-path", kind).stdout.strip())
        paths.append(value if value.is_absolute() else source / value)
    index, objects = paths
    if index.is_symlink() or not index.is_file() or index.stat().st_size > 16_777_216:
        _fail("SOURCE_IDENTITY_INVALID", "GIT_INDEX",
              "The Git index is not a bounded regular file.",
              "Use a fresh standalone checkout at the campaign commit.")
    if (objects / "info" / "alternates").exists():
        _fail("SOURCE_IDENTITY_INVALID", "GIT_OBJECTS",
              "Alternate Git object databases are not accepted.",
              "Use a fresh standalone checkout at the campaign commit.")
    with tempfile.TemporaryDirectory(prefix="pvfast-preflight-git-") as scratch:
        metadata = Path(scratch)
        (metadata / "refs").mkdir()
        (metadata / "HEAD").write_text(f"{base}\n", encoding="ascii")
        (metadata / "config").write_text(
            "[core]\nrepositoryformatversion = 0\nbare = false\n", encoding="ascii")
        trusted = (metadata, objects.resolve())
        if "--cached" in args:
            (metadata / "index").write_bytes(index.read_bytes())
            shared_value = _git(source, "rev-parse", "--shared-index-path").stdout.strip()
            if shared_value:
                shared = Path(shared_value)
                if not shared.is_absolute():
                    shared = source / shared
                if (not re.fullmatch(r"sharedindex\.[0-9a-f]{40,64}", shared.name)
                        or shared.is_symlink() or not shared.is_file()
                        or shared.resolve().parent != index.resolve().parent
                        or shared.stat().st_size > 16_777_216):
                    _fail("SOURCE_IDENTITY_INVALID", "GIT_INDEX",
                          "The shared Git index is not a bounded regular backing file.",
                          "Use a fresh checkout or disable split-index mode.")
                (metadata / shared.name).write_bytes(shared.read_bytes())
        else:
            # Fresh tree entries have no cached worktree stat information or
            # assume-unchanged/skip-worktree flags that could hide changed bytes.
            _execute_git(source, "read-tree", base, trusted_metadata=trusted)
        return _execute_git(source, *args, binary=binary, check=check,
                            trusted_metadata=trusted)


def _strip_rust_noncode(line: str, state: dict[str, Any]) -> str:
    out: list[str] = []
    width = 0
    index = 0
    while index < len(line):
        mode = state.get("mode", "code")
        if mode == "line_comment":
            break
        if mode == "raw":
            hashes = int(state.get("hashes", 0))
            closer = '"' + "#" * hashes
            found = line.find(closer, index)
            if found == -1:
                return "".join(out)
            index = found + len(closer)
            state["mode"] = "code"
            continue
        if mode == "string":
            quote = '"'
            escape = bool(state.get("escape", False))
            while index < len(line):
                char = line[index]
                index += 1
                if escape:
                    escape = False
                elif char == "\\":
                    escape = True
                elif char == quote:
                    state["mode"] = "code"
                    break
            # splitlines removes the newline, which consumes any trailing escape.
            state["escape"] = False
            out.append(quote)
            width += 1
            continue
        if mode == "block_comment":
            depth = int(state.get("block_depth", 1))
            while index < len(line):
                two = line[index:index + 2]
                if two == "/*":
                    depth += 1
                    index += 2
                elif two == "*/":
                    depth -= 1
                    index += 2
                    if depth == 0:
                        state["mode"] = "code"
                        state.pop("block_depth", None)
                        break
                else:
                    index += 1
            if depth:
                state["block_depth"] = depth
                return "".join(out)
            continue
        two = line[index:index + 2]
        if two == "//":
            state["mode"] = "line_comment"
            break
        if two == "/*":
            out.append(" ")
            width += 1
            state["mode"] = "block_comment"
            state["block_depth"] = 1
            index += 2
            continue
        if line[index] == "r" or line[index:index + 2] == "br":
            cursor = index + 1
            if line[index] == "b" and cursor < len(line) and line[cursor] == "r":
                cursor += 1
            hashes = 0
            while cursor < len(line) and line[cursor] == "#":
                hashes += 1
                cursor += 1
            if cursor < len(line) and line[cursor] == '"':
                state["mode"] = "raw"
                state["hashes"] = hashes
                index = cursor + 1
                continue
        if line[index] == '"' or (line[index] == "b" and line[index:index + 2] == 'b"'):
            state["mode"] = "string"
            state["escape"] = False
            index += 2 if line[index] == "b" else 1
            continue
        char_start = index + 1 if line[index:index + 2] == "b'" else index
        # Every character of code reaches here: test the quote before the regex.
        char_match = line[char_start] == "'" and CHAR_LITERAL_RE.match(line, char_start)
        if char_match:
            out.append("''")
            width += 2
            index = char_match.end()
            continue
        padding = max(0, index - width)
        out.append(" " * padding + line[index])
        width += padding + 1
        index += 1
    if state.get("mode") == "line_comment":
        state["mode"] = "code"
    return "".join(out)


def _executable_token_matches(code: str) -> list[re.Match[str]]:
    matches = []
    for match in UNSAFE_TOKEN_RE.finditer(code):
        if match.group(0) == "unsafe":
            if code[max(0, match.start() - 2):match.start()] == "r#":
                continue
            # Appending to an ASCII starter tests XID_Continue, including marks.
            neighbors = code[max(0, match.start() - 1):match.start()] + code[match.end():match.end() + 1]
            if any(character not in "\u200c\u200d" and ("a" + character).isidentifier()
                   for character in neighbors):
                continue
        matches.append(match)
    return matches


def _executable_tokens(text: str) -> list[tuple[str, int, int]]:
    state: dict[str, Any] = {"mode": "code"}
    tokens: list[tuple[str, int, int]] = []
    stripped = "\n".join(
        _strip_rust_noncode(line, state) for line in text.split("\n")
    )
    for match in _executable_token_matches(stripped):
        prefix = stripped[:match.start()]
        line_number = prefix.count("\n") + 1
        column = len(prefix.rsplit("\n", 1)[-1]) + 1
        label = "unsafe" if match.group(0).startswith("unsafe") else "target_feature("
        tokens.append((label, line_number, column))
    return tokens


def _detached_execution_tokens(text: str) -> list[tuple[str, int, int]]:
    state: dict[str, Any] = {"mode": "code"}
    stripped = "\n".join(
        _strip_rust_noncode(line, state) for line in text.split("\n")
    )
    tokens: list[tuple[str, int, int]] = []
    for match in DETACHED_WORK_TOKEN_RE.finditer(stripped):
        prefix = stripped[:match.start()]
        tokens.append(
            (
                match.group(1),
                prefix.count("\n") + 1,
                len(prefix.rsplit("\n", 1)[-1]) + 1,
            )
        )
    return tokens


def _inner_test_gates(text: str) -> list[tuple[str, int, int]]:
    state: dict[str, Any] = {"mode": "code"}
    code = "\n".join(_strip_rust_noncode(line, state) for line in text.split("\n"))
    gates = []
    for match in re.finditer(r"#\s*!\s*\[\s*(?:r#)?(?:cfg|cfg_attr)\s*\(", code):
        prefix = code[:match.start()]
        gates.append((match.group(0), prefix.count("\n") + 1,
                      len(prefix.rsplit("\n", 1)[-1]) + 1))
    return gates


def _cfg_test_attribute_prefixes(
    text: str, expected_count: int | None = None,
) -> list[tuple[str, int, int]] | None:
    state: dict[str, Any] = {"mode": "code"}
    code = "\n".join(_strip_rust_noncode(line, state) for line in text.split("\n"))
    # Refuse changed marker counts before walking and copying attached chains.
    if expected_count is not None and code.count("#[cfg(test)]") != expected_count:
        return None
    prefixes: list[tuple[str, int, int]] = []
    for marker in re.finditer(re.escape("#[cfg(test)]"), code):
        end = marker.start()
        start = end
        # Outer attributes remain attached across whitespace and comments.
        while True:
            cursor = start - 1
            while cursor >= 0 and code[cursor].isspace():
                cursor -= 1
            if cursor < 0 or code[cursor] != "]":
                break
            depth = 1
            cursor -= 1
            while cursor >= 0 and depth:
                depth += (code[cursor] == "]") - (code[cursor] == "[")
                cursor -= 1
            while cursor >= 0 and code[cursor].isspace():
                cursor -= 1
            if depth or cursor < 0 or code[cursor] != "#":
                break
            start = cursor
        preceding = code[:start]
        prefixes.append((re.sub(r"\s+", "", code[start:end]),
                         preceding.count("\n") + 1,
                         len(preceding.rsplit("\n", 1)[-1]) + 1))
    return prefixes


def _cfg_test_regions(text: str) -> list[tuple[int, int]]:
    lines = text.split("\n")
    state: dict[str, Any] = {"mode": "code"}
    stripped = [_strip_rust_noncode(line, state) for line in lines]
    regions: list[tuple[int, int]] = []
    index = 0
    while index < len(lines):
        if "#[cfg(test)]" not in stripped[index]:
            index += 1
            continue
        seek = index + 1
        while seek < len(stripped) and "{" not in stripped[seek]:
            seek += 1
        if seek >= len(stripped):
            regions.append((index + 1, len(lines)))
            break
        depth = 0
        for cursor in range(seek, len(stripped)):
            depth += stripped[cursor].count("{") - stripped[cursor].count("}")
            if depth <= 0:
                regions.append((index + 1, cursor + 1))
                index = cursor + 1
                break
        else:
            regions.append((index + 1, len(lines)))
            break
    if state.get("mode") not in {"code", None} and regions:
        regions[-1] = (regions[-1][0], len(lines))
    return regions


_QUOTED = {"a": 7, "b": 8, "t": 9, "n": 10, "v": 11, "f": 12, "r": 13, '"': 34, "\\": 92}
_OCTAL = re.compile(r"[0-3][0-7]{2}")


def _unparsable_diff(message: str) -> NoReturn:
    raise PreflightError("PATCH_INVALID", [Violation(
        "CANONICAL_PATCH", None, None, None, message,
        "Regenerate the patch with git diff from the pinned checkout, unedited.")])


def _diff_path(header: str) -> str:
    """The path a `+++ ` header names, unquoted as git apply reads it: git writes an unusual name
    in C quotes ("b/a\\tb.rs", octal for bytes beyond ASCII)."""
    if not header.startswith('"'):
        path = header.split("\t", 1)[0]
    else:
        raw, index = bytearray(), 1
        while index < len(header) and header[index] != '"':
            if header[index] != "\\":
                raw += header[index].encode("utf-8")
                index += 1
            elif header[index + 1:index + 2] in _QUOTED:
                raw.append(_QUOTED[header[index + 1]])
                index += 2
            elif _OCTAL.fullmatch(header[index + 1:index + 4]):
                raw.append(int(header[index + 1:index + 4], 8))
                index += 4
            else:
                _unparsable_diff("A quoted path in the patch has an escape git does not write.")
        if index >= len(header):
            _unparsable_diff("A quoted path in the patch never closes.")
        try:
            path = raw.decode("utf-8")
        except UnicodeDecodeError:
            _unparsable_diff("A quoted path in the patch is not UTF-8.")
    return path[2:] if path.startswith("b/") else path


def _hunks(patch: str) -> list[tuple[str, int, int, int, list[str]]]:
    """Each hunk of a unified diff as (path, old start, old count, new start, body lines).

    A hunk's body is read by the counts in its header, so a line inside it is never taken for a
    file header: an added line whose text starts with "++ " shows as "+++ ..." and cannot switch
    the path the following hunks are charged to. A body that holds more or fewer lines than its
    header counts is refused, never read past."""
    hunks: list[tuple[str, int, int, int, list[str]]] = []
    lines = patch.split("\n")
    current: str | None = None
    index = 0
    while index < len(lines):
        line = lines[index]
        index += 1
        if line.startswith("+++ "):
            current = _diff_path(line[4:])
            continue
        match = HUNK_RE.fullmatch(line)
        if not match or current is None:
            continue
        old_start, old_count = int(match.group(1)), int(match.group(2) or "1")
        new_start, new_count = int(match.group(3)), int(match.group(4) or "1")
        old_left, new_left, body = old_count, new_count, []
        while index < len(lines) and (old_left > 0 or new_left > 0 or lines[index].startswith("\\")):
            body_line = lines[index]
            if body_line.startswith("\\"):
                pass
            elif body_line.startswith("-"):
                old_left -= 1
            elif body_line.startswith("+"):
                new_left -= 1
            elif body_line.startswith(" ") or body_line == "":
                old_left -= 1
                new_left -= 1
            else:
                break
            if old_left < 0 or new_left < 0:
                _unparsable_diff("A hunk holds more lines than its header counts.")
            body.append(body_line)
            index += 1
        if old_left or new_left:
            _unparsable_diff("A hunk holds fewer lines than its header counts.")
        hunks.append((current, old_start, old_count, new_start, body))
    return hunks


def _hunk_ranges(patch: str, wanted_path: str) -> list[tuple[int, int]]:
    ranges: list[tuple[int, int]] = []
    for path, start, count, _new_start, _body in _hunks(patch):
        if path == wanted_path:
            ranges.append((start, start + count - 1) if count else (max(start - 1, 1), start))
    return ranges


def _changed_candidate_lines(patch: str, wanted_path: str) -> set[int]:
    changed: set[int] = set()
    for path, _start, _count, new_line, body in _hunks(patch):
        if path != wanted_path:
            continue
        for line in body:
            if line.startswith("+"):
                changed.add(new_line)
                new_line += 1
            elif line.startswith(" ") or line == "":
                new_line += 1
    return changed


def _fail(reason: str, rule: str, message: str, repair: str,
          path: str | None = None, line: int | None = None,
          column: int | None = None) -> None:
    raise PreflightError(reason, [Violation(rule, path, line, column, message, repair)])


def _redact_url(value: str) -> str:
    """Show a remote URL without userinfo, query, fragment or control characters."""
    shown = "".join(char if char.isprintable() else "?" for char in value)
    try:
        parts = urlsplit(shown)
    except ValueError:
        return "<unparseable URL>"
    if parts.scheme and parts.netloc:
        host = parts.netloc.rpartition("@")[2]
        netloc = "***@" + host if "@" in parts.netloc else host
        return urlunsplit((parts.scheme, netloc, parts.path, "", ""))
    _, at, rest = shown.rpartition("@")
    return "***@" + rest if at else shown


def _check_checkout_identity(source: Path, commit: str, tree: str, repository: str,
                             base: str, git: Any = None) -> None:
    """Refuse unless source is the checkout top level, HEAD is commit, HEAD's tree is
    tree and origin normalizes to repository; name the first fact that differs.

    Admission is all four together; the order only chooses which mismatch is reported.
    """
    def refuse(message: str, repair: str) -> None:
        _fail("SOURCE_IDENTITY_INVALID", "SOURCE_IDENTITY", message, repair)

    git = git or _git
    root = git(source, "rev-parse", "--show-toplevel").stdout.strip()
    if Path(root).resolve() != source:
        refuse(f"Source is inside the checkout at {root}, not its top level.",
               f"Pass {root} as the source.")
    head = git(source, "rev-parse", "HEAD^{commit}").stdout.strip()
    if head != commit:
        refuse(f"HEAD is {head}; the {base} is {commit}.",
               f"Run git checkout --detach {commit}, with edits left unstaged.")
    head_tree = git(source, "rev-parse", "HEAD^{tree}").stdout.strip()
    if head_tree != tree:
        refuse(f"HEAD tree is {head_tree}; the {base} tree is {tree}.",
               f"Use a fresh clone of {repository} at commit {commit}.")
    remote = git(source, "remote", "get-url", "origin").stdout.strip()
    if _normalize_repository_url(remote) != _normalize_repository_url(repository):
        refuse(f"origin is {_redact_url(remote)}; the {base} is {repository}. "
               "Commit and tree match.",
               f"Run git remote set-url origin {repository}")


def preflight_source(source: Path, *, client_version: str) -> tuple[bytes, dict[str, Any]]:
    """Return only bytes bound to the frozen source and complete public edit policy.

    A successful return establishes exact upstream commit/tree/repository identity,
    a clean index with no untracked files, a canonical patch limited to allowed
    regular files, and preservation of protected regions and executable-token limits.
    Candidate code is never executed by this boundary.
    """
    source = source.expanduser().absolute()
    if source.is_symlink() or not source.is_dir() or source.resolve() != source:
        _fail("SOURCE_IDENTITY_INVALID", "SOURCE_IDENTITY",
              "Source must be a regular absolute directory without symlink components.",
              "Use the absolute path to a regular checkout of starkware-libs/proving.")
    _check_checkout_identity(source, UPSTREAM_COMMIT, UPSTREAM_TREE, UPSTREAM_REPOSITORY,
                             "frozen campaign base")
    git_dir = Path(_git(source, "rev-parse", "--git-dir").stdout.strip())
    if not git_dir.is_absolute():
        git_dir = source / git_dir
    if (git_dir / "objects" / "info" / "alternates").exists():
        _fail("SOURCE_IDENTITY_INVALID", "GIT_OBJECTS",
              "Alternate Git object databases are not accepted.",
              "Use a normal standalone clone of the pinned repository.")
    if _git(source, "diff", "--cached", "--quiet", check=False).returncode != 0:
        _fail("SOURCE_INDEX_DIRTY", "CLEAN_INDEX",
              "The Git index contains staged changes.",
              "Unstage the candidate edits, keep them in the working tree, and rerun submit.")
    untracked = _git(source, "ls-files", "--others", "--exclude-standard").stdout.splitlines()
    if untracked:
        _fail("SOURCE_UNTRACKED_FILES", "NO_UNTRACKED_FILES",
              "The checkout contains untracked files.",
              "Move or remove untracked files before generating the candidate patch.", untracked[0])

    raw_status = _git(
        source, "diff", "--name-status", "-z", "--no-renames", "HEAD", "--",
        binary=True,
    ).stdout
    fields = [field for field in raw_status.split(b"\0") if field]
    statuses: list[tuple[str, str]] = []
    if len(fields) % 2:
        _fail("PATCH_INVALID", "CANONICAL_PATCH",
              "Git returned an incomplete changed-path record.",
              "Recreate the checkout and keep only ordinary text modifications.")
    for index in range(0, len(fields), 2):
        try:
            status = fields[index].decode("ascii")
            path = fields[index + 1].decode("utf-8")
            statuses.append((status, path))
        except UnicodeError:
            _fail("PATCH_INVALID", "CANONICAL_PATCH", "Git returned an invalid changed-path record.",
                  "Recreate the checkout and keep only ordinary text modifications.")
    if not statuses:
        _fail("INERT_PATCH_EMPTY", "NONEMPTY_PATCH", "No candidate edits were found.",
              "Edit one of the two allowed SIMD FFT files, then rerun submit.")
    for status, path in statuses:
        if status != "M" or path not in ALLOWED_PATHS:
            _fail("EDIT_SURFACE_VIOLATION", "ALLOWED_PATHS",
                  f"Changed path is outside the frozen edit surface or changes file identity: {path}",
                  "Keep ordinary content edits only in ifft.rs and/or rfft.rs.", path)
        target = source / path
        if (target.is_symlink() or not target.is_file()
                or target.stat().st_mode & 0o111):
            _fail("EDIT_SURFACE_VIOLATION", "REGULAR_FILE_ONLY",
                  f"Changed path is not a non-executable regular file: {path}",
                  "Restore the file mode and submit only ordinary text edits.", path)
    mode_summary = _git(
        source, "diff", "--no-renames", "--summary", "HEAD", "--",
    ).stdout.strip()
    if mode_summary:
        _fail("EDIT_SURFACE_VIOLATION", "REGULAR_FILE_ONLY",
              "The patch changes a file mode or file identity.",
              "Restore the original file mode and submit content edits only.")

    whitespace = _git(source, "diff", "--check", "HEAD", "--", check=False)
    if whitespace.returncode != 0:
        detail = whitespace.stdout.split("\n")[0] if whitespace.stdout else "patch whitespace error"
        for path in ALLOWED_PATHS:
            match = re.fullmatch(rf"{re.escape(path)}:(\d+): (.+)", detail)
            if match:
                message = match[2]
                column = 1 if message == "leftover conflict marker" else None
                _fail("PATCH_WHITESPACE_ERROR", "DIFF_CHECK", message,
                      "Resolve the conflict or whitespace error at this location and rerun submit.",
                      path, int(match[1]), column)
        _fail("PATCH_WHITESPACE_ERROR", "DIFF_CHECK", detail,
              "Fix the reported whitespace error and rerun submit.")
    patch = _git(source, "diff", "--binary", "--no-ext-diff", "--no-renames",
                 "--full-index", "HEAD", "--", binary=True).stdout
    if not patch or len(patch) > MAX_PATCH_BYTES or b"GIT binary patch" in patch:
        reason = "TRANSPORT_LIMIT_EXCEEDED" if len(patch) > MAX_PATCH_BYTES else "PATCH_INVALID"
        _fail(reason, "CANONICAL_PATCH", "Patch is empty, binary, or exceeds the public byte limit.",
              "Keep a nonempty text-only patch under 256 KiB in the allowed files.")
    try:
        patch_text = patch.decode("utf-8")
    except UnicodeDecodeError:
        _fail("PATCH_INVALID", "UTF8_PATCH", "Patch is not canonical UTF-8 text.",
              "Submit UTF-8 Rust source changes only.")
    changed_paths = sorted(path for _status, path in statuses)
    if "\r" in patch_text:
        for path in changed_paths:
            text = (source / path).read_bytes().decode("utf-8", errors="strict")
            offset = text.find("\r")
            if offset >= 0:
                prefix = text[:offset]
                _fail("PATCH_INVALID", "CANONICAL_PATCH",
                      "Source contains a carriage return; the hosted parser requires LF-only text.",
                      "Remove carriage returns from this source file and rerun submit.",
                      path, prefix.count("\n") + 1, len(prefix.rsplit("\n", 1)[-1]) + 1)
        _fail("PATCH_INVALID", "CANONICAL_PATCH",
              "The patch contains a carriage return; the hosted parser requires LF-only text.",
              "Remove carriage returns from the changed source and rerun submit.")
    if "\\ No newline at end of file" in patch_text:
        _fail("PATCH_INVALID", "CANONICAL_PATCH",
              "Every changed source file must retain its final newline.",
              "Restore the final newline in each changed Rust source file and rerun submit.")

    violations: list[Violation] = []
    for path in changed_paths:
        base = _git(source, "show", f"HEAD:{path}").stdout
        current = (source / path).read_text(encoding="utf-8", errors="strict")
        # The frozen FFT files contain no inner cfg/cfg_attr gates. Such a gate
        # can disable the enclosing module and every owned test within it.
        inner_gates = _inner_test_gates(current)
        if inner_gates:
            _token, line, column = inner_gates[0]
            violations.append(Violation(
                "PROTECTED_CFG_TEST_REGION", path, line, column,
                "An inner cfg/cfg_attr attribute can disable the enclosing module's owned tests.",
                "Remove the inner gating attribute; preserve evaluator-owned test discovery.",
            ))
        base_tokens = _executable_tokens(base)
        candidate_tokens = _executable_tokens(current)
        excess = len(candidate_tokens) - len(base_tokens)
        if excess > 0:
            changed_lines = _changed_candidate_lines(patch_text, path)
            changed_tokens = [item for item in candidate_tokens if item[1] in changed_lines]
            reported_tokens = changed_tokens[:excess]
            for item in candidate_tokens:
                if len(reported_tokens) >= excess:
                    break
                if item not in reported_tokens:
                    reported_tokens.append(item)
            for token, line, column in reported_tokens:
                violations.append(Violation(
                    "ZERO_NET_NEW_EXECUTABLE_TOKENS", path, line, column,
                    f"Added executable `{token}`; the campaign allows zero net-new tokens.",
                    "Remove the new unsafe or target_feature construct and use existing safe SIMD APIs.",
                ))
        if FORBID_NEW_DETACHED_WORK:
            # Timing invariant: candidate work must finish before the compact
            # RUN response. Policy v6 therefore permits no net-new detached
            # execution identifiers that could continue into untimed fetches.
            base_detached = _detached_execution_tokens(base)
            candidate_detached = _detached_execution_tokens(current)
            detached_excess = len(candidate_detached) - len(base_detached)
            if detached_excess > 0:
                changed_lines = _changed_candidate_lines(patch_text, path)
                changed_tokens = [
                    item for item in candidate_detached if item[1] in changed_lines
                ]
                reported_tokens = changed_tokens[:detached_excess]
                for item in candidate_detached:
                    if len(reported_tokens) >= detached_excess:
                        break
                    if item not in reported_tokens:
                        reported_tokens.append(item)
                for token, line, column in reported_tokens:
                    violations.append(Violation(
                        "ZERO_NET_NEW_DETACHED_EXECUTION_IDENTIFIERS",
                        path,
                        line,
                        column,
                        f"Added executable `{token}`; deferred work could escape the timed interval.",
                        "Use joined parallel work that completes before the optimized function returns.",
                    ))
        base_prefixes = _cfg_test_attribute_prefixes(base)
        assert base_prefixes is not None
        current_prefixes = _cfg_test_attribute_prefixes(current, len(base_prefixes))
        if (current_prefixes is None or [item[0] for item in base_prefixes]
                != [item[0] for item in current_prefixes]):
            changed_prefix = next((item for index, item in enumerate(current_prefixes or [])
                                   if index >= len(base_prefixes)
                                   or item[0] != base_prefixes[index][0]), ("", 1, 1))
            violations.append(Violation(
                "PROTECTED_CFG_TEST_REGION", path, changed_prefix[1], changed_prefix[2],
                "An added or changed attribute controls an evaluator-owned test module.",
                "Restore the test module's attached attributes and edit production code only.",
            ))
        regions = _cfg_test_regions(base)
        zero_context_patch = _git(
            source, "diff", "--unified=0", "--no-ext-diff", "--no-renames",
            "HEAD", "--", path,
        ).stdout
        for start, end in _hunk_ranges(zero_context_patch, path):
            if any(start <= region_end and end >= region_start
                   for region_start, region_end in regions):
                violations.append(Violation(
                    "PROTECTED_CFG_TEST_REGION", path, start, 1,
                    "The patch touches an evaluator-owned #[cfg(test)] region.",
                    "Restore the protected test region and edit production code only.",
                ))
    if violations:
        raise PreflightError("EDIT_SURFACE_VIOLATION", violations)

    # The checkout is participant-controlled and may change while it is being
    # inspected. Return only when the index, untracked set, and exact upload
    # bytes are still the state that passed every check above.
    final_patch = _git(source, "diff", "--binary", "--no-ext-diff", "--no-renames",
                       "--full-index", "HEAD", "--", binary=True).stdout
    if (_git(source, "diff", "--cached", "--quiet", check=False).returncode != 0
            or _git(source, "ls-files", "--others", "--exclude-standard").stdout.splitlines()
            or final_patch != patch):
        _fail("SOURCE_MUTATED_DURING_PREFLIGHT", "STABLE_SOURCE",
              "The checkout changed while its candidate patch was being validated.",
              "Stop concurrent edits and rerun submit from the same pinned checkout.")

    digest = hashlib.sha256(patch).hexdigest()
    checks = [
        {"name": "source-identity", "outcome": "passed"},
        {"name": "canonical-patch", "outcome": "passed"},
        {"name": "edit-surface", "outcome": "passed"},
        {"name": "zero-net-new-executable-tokens", "outcome": "passed"},
        {"name": "protected-test-regions", "outcome": "passed"},
    ]
    receipt_body = {
        "schema": SCHEMA,
        "status": "PASS",
        "truth_label": "PUBLIC_STATIC_POLICY_CONFORMANCE_NOT_AN_EVALUATION",
        "reason_code": "PUBLIC_PREFLIGHT_PASSED",
        "campaign_id": CAMPAIGN_ID,
        "campaign_digest": CAMPAIGN_DIGEST,
        "public_policy_digest": PUBLIC_POLICY["public_policy_digest"],
        "base_commit": UPSTREAM_COMMIT,
        "base_tree": UPSTREAM_TREE,
        "patch_digest": digest,
        "patch_size": len(patch),
        "changed_paths": changed_paths,
        "client_version": client_version,
        "completed_at": datetime.now(timezone.utc).isoformat(
            timespec="seconds"
        ).replace("+00:00", "Z"),
        "checks": checks,
        "violations": [],
        "uploaded": False,
    }
    return patch, {
        **receipt_body,
        "receipt_digest": hashlib.sha256(canonical_json_bytes(receipt_body)).hexdigest(),
    }


def failure_report(exc: PreflightError, *, client_version: str) -> dict[str, Any]:
    return {
        "schema": SCHEMA,
        "status": "FAILED",
        "truth_label": "PUBLIC_STATIC_POLICY_CONFORMANCE_NOT_AN_EVALUATION",
        "reason_code": exc.reason_code,
        "campaign_id": CAMPAIGN_ID,
        "campaign_digest": CAMPAIGN_DIGEST,
        "public_policy_digest": PUBLIC_POLICY["public_policy_digest"],
        "base_commit": UPSTREAM_COMMIT,
        "base_tree": UPSTREAM_TREE,
        "patch_digest": None,
        "changed_paths": [],
        "client_version": client_version,
        "checks": [],
        "violations": [violation.as_dict() for violation in exc.violations],
        "repair_prompt": (
            "Repair every listed public-policy violation in the same pinned checkout, "
            "then rerun ./pvfast remote submit --source /absolute/path/to/proving "
            "--proposal-id <admitted-proposal-id>. "
            "Do not upload based on your own assessment."
        ),
        "uploaded": False,
    }

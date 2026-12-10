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
    """Refuse oversized, binary, mode-changing, symlink or out-of-surface patches."""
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
    if any(line.strip().startswith(("mode change", "rename", "copy"))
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


_CFG_CALL = re.compile(r"(?<![A-Za-z0-9_])cfg\(")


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

"""What a frontier promotion refuses beyond the source policy, shared by the frontier autopilot's
review and the client's check before upload, so the client names it before a job is spent.

A promoted frontier runs on every participant's machine, so promotion takes a second look for uses
that reach the host or the outside world, or start threads beside the prover's rayon pool. The
source policy refuses most of them already; network access and threads built outside rayon it lets
through. Like the policy's own counts, uses are counted in code (comments and strings aside), file
by file against the pinned commit, so a use the pinned file has may move or be re-indented. Clock
reads are allowed: every proof must match the frontier's byte for byte, and the evaluator keeps its
own time.
"""
from __future__ import annotations

import collections
import re
from pathlib import Path

try:  # in-repository package import
    from . import internal_source_policy as isp
    from . import public_preflight as pp
except ImportError:  # flat import from the participant bundle
    import internal_source_policy as isp  # type: ignore[no-redef]
    import public_preflight as pp  # type: ignore[no-redef]

FORBIDDEN = re.compile(
    r"\b(std::env|env::var|std::fs|fs::|std::process|process::Command|thread::spawn|std::net|"
    r"TcpStream|UdpSocket|include_bytes!|include_str!|global_asm!|asm!|thread::scope|"
    r"thread::Builder|spawn_scoped)")
NETWORK = frozenset({"std::net", "TcpStream", "UdpSocket"})
THREADS = frozenset({"thread::spawn", "thread::scope", "thread::Builder", "spawn_scoped"})
RULE = "NOT_PROMOTABLE"
_UNPROMOTABLE = "a promotion refuses it, so this result could be measured but never join the frontier"
_WORDS = {
    "network": (f"Adds network access (`{{use}}`): the proof runs offline, and {_UNPROMOTABLE}.",
                "Remove the network code; nothing in a proof needs it."),
    "threads": (f"Starts threads outside rayon (`{{use}}`): {_UNPROMOTABLE}.",
                "Use rayon's join or par_iter for parallel work, as the prover does."),
    "host": (f"Reaches the host (`{{use}}`): {_UNPROMOTABLE}.",
             "Keep the working set in memory and read nothing from the host."),
}


def new_uses(base: str, current: str,
             changed_lines: frozenset[int] = frozenset()) -> list[tuple[str, int, int]]:
    """(use, line, column) of each use `current` has beyond `base`, in code only, those on changed
    lines first, as the source policy reports its own tokens; sorted by position."""
    code = isp._code(current)
    excess = (collections.Counter(match.group(0) for match in FORBIDDEN.finditer(code))
              - collections.Counter(match.group(0) for match in FORBIDDEN.finditer(isp._code(base))))
    found = [(match.group(0), *isp._position(code, match.start())) for match in FORBIDDEN.finditer(code)]
    reported: list[tuple[str, int, int]] = []
    for on_changed_line in (True, False):
        for use, line, column in found:
            if excess[use] > 0 and (line in changed_lines) == on_changed_line:
                reported.append((use, line, column))
                excess[use] -= 1
    return sorted(reported, key=lambda item: item[1:])


def violations(source: Path, patch_text: str, changed_paths: list[str]) -> list[pp.Violation]:
    """What promotion would refuse in a checked-out patch: each new use in its changed Rust files,
    against the pinned commit at HEAD, one per kind and line (`std::net::TcpStream` is one)."""
    found: list[pp.Violation] = []
    seen: set[tuple[str, int, str]] = set()
    for path in changed_paths:
        if not path.endswith(".rs") or not (source / path).is_file():
            continue
        shown = pp._git(source, "show", f"HEAD:{path}", check=False)
        base = shown.stdout if shown.returncode == 0 else ""
        current = (source / path).read_text(encoding="utf-8", errors="replace")
        changed = frozenset(pp._changed_candidate_lines(patch_text, path))
        for use, line, column in new_uses(base, current, changed):
            kind = "network" if use in NETWORK else "threads" if use in THREADS else "host"
            if (path, line, kind) in seen:
                continue
            seen.add((path, line, kind))
            message, repair = _WORDS[kind]
            found.append(pp.Violation(RULE, path, line, column, message.format(use=use), repair))
    return found

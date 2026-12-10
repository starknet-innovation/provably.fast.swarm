"""The shared site Worker as a challenge site's export publishes it: without the code between its
private-host markers, which serves private instances only. Refuses to return a copy that still
names one."""
from __future__ import annotations

import re
from pathlib import Path

WORKER = Path(__file__).resolve().parent / "worker.js"
LEFTOVER = re.compile(r"private-host|PRIVATE_|privateHost|pvfast-private|lab\.provably")


def public_worker(source: str | None = None) -> str:
    lines, inside = [], False
    for line in (WORKER.read_text() if source is None else source).splitlines(keepends=True):
        mark = line.strip()
        if mark == "// private-host:begin":
            if inside:
                raise ValueError("worker.js: nested private-host markers")
            inside = True
        elif mark == "// private-host:end":
            if not inside:
                raise ValueError("worker.js: a private-host end without a begin")
            inside = False
        elif not inside:
            lines.append(line)
    if inside:
        raise ValueError("worker.js: an unclosed private-host block")
    text = "".join(lines)
    found = LEFTOVER.search(text)
    if found:
        raise ValueError(f"worker.js: private-instance code outside the markers ({found.group(0)!r})")
    return text

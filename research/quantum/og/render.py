"""Draw quantum.provably.fast's share image from the live boards.

    python3 research/quantum/og/render.py OUT.png [BOARD.json]

The figures are the page's number at the top (board.js, claim()), computed the same way: a
STARK's 2^48 hash calls at the cheapest BLAKE2s circuit, against Shor's 2n = 508 point additions
at the cheapest BN254 point addition (the 2017 bound until that board has a circuit). The card
(card.html) is filled and drawn by headless Chrome (CHROME names another binary). Prints the
figures; exits 1 and writes nothing when the boards or Chrome are not there.
"""
from __future__ import annotations

import html
import json
import math
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
RESULTS = "https://provably.fast/api/participation/quantum/results"
# Chrome draws nothing while a Mac's display sleeps (it exits 0 and saves no file), so a headless
# shell, which needs no display, goes first when one is installed (Playwright keeps one).
SHELLS = sorted(Path.home().glob("Library/Caches/ms-playwright/chromium_headless_shell-*/chrome-headless-shell-*/chrome-headless-shell"))
CHROME = os.environ.get("CHROME") or (str(SHELLS[-1]) if SHELLS else "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
CURVE_BITS, CALLS = 254, 2 ** 48
CURVE_BOUND = (448 * math.log2(CURVE_BITS) + 4090) * CURVE_BITS ** 3
NAMES = [(1e33, "decillion"), (1e30, "nonillion"), (1e27, "octillion"), (1e24, "septillion"), (1e21, "sextillion"),
         (1e18, "quintillion"), (1e15, "quadrillion"), (1e12, "trillion"), (1e9, "billion"), (1e6, "million")]
YEAR = 31_557_600
SPANS = [(YEAR * 1e9, "billion years"), (YEAR * 1e6, "million years"), (YEAR, "years"), (86_400, "days"),
         (3_600, "hours"), (60, "minutes"), (1, "seconds")]


def named(n: float) -> str:
    size, word = next(((at, name) for at, name in NAMES if n >= at), (1, ""))
    v = n / size
    return (f"{v:.0f}" if v >= 10 else f"{v:.1f}") + (f" {word}" if word else "")


def whole(n: float) -> int:
    """Three leading digits, then zeros: 133,000,000."""
    digits = math.floor(math.log10(n)) + 1
    return math.floor(n / 10 ** (digits - 3)) * 10 ** (digits - 3)


def figures(n: float) -> str:
    return f"{float(f'{n:.3g}'):,.0f}" if n >= 100 else f"{n:.0f}" if n >= 10 else f"{n:.1f}"


def span(seconds: float) -> str:
    size, unit = next(((at, name) for at, name in SPANS if seconds >= at), (1, "seconds"))
    return f"{figures(seconds / size)} {unit}"


def cheapest(board: dict, name: str) -> int | None:
    entry = (board.get("units") or {}).get(name) or {}
    counts = [p["toffoli_count"] for p in [entry.get("baseline"), entry.get("record"), *(entry.get("frontier") or [])]
              if p and not p.get("broken_by") and isinstance(p.get("toffoli_count"), int) and p["toffoli_count"] > 0]
    return min(counts) if counts else None


def machine(qubits: int, toffolis: float) -> float:
    """Seconds on a real machine: board.js's machine(), the model of Microsoft's resource estimator at its defaults."""
    layout, cycles, d = 2 * qubits + math.ceil(math.sqrt(8 * qubits)) + 1, 3 * toffolis, 3
    while layout * cycles * 0.03 * 0.1 ** ((d + 1) / 2) > 5e-4:
        d += 2
    return cycles * 400e-9 * d


def qubits_of(board: dict, name: str, toffolis: int) -> int:
    entry = (board.get("units") or {}).get(name) or {}
    return next(p["qubits"] for p in [entry.get("baseline"), entry.get("record"), *(entry.get("frontier") or [])]
                if p and not p.get("broken_by") and p.get("toffoli_count") == toffolis)


def figures_of(board: dict) -> dict | None:
    per_call, per_add = cheapest(board, "blake2s"), cheapest(board, "ecadd-bn254")
    if per_call is None:
        return None
    stark = CALLS * per_call
    curve = 2 * CURVE_BITS * per_add if per_add else CURVE_BOUND
    ratio = stark / curve
    curve_time = machine(qubits_of(board, "ecadd-bn254", per_add), curve) if per_add else machine(2312, curve)
    stark_time = machine(qubits_of(board, "blake2s", per_call), stark)
    return {"RATIO": named(ratio) if ratio >= 1e6 else f"{whole(ratio):,}", "CURVE_TIME": span(curve_time), "STARK_TIME": span(stark_time)}


def render(out: Path, board: dict) -> dict | None:
    fields = figures_of(board)
    if fields is None or not Path(CHROME).exists():
        return None
    card = (HERE / "card.html").read_text()
    for key, value in fields.items():
        card = card.replace("{{" + key + "}}", html.escape(value))
    left = re.search(r"\{\{[A-Z_]+\}\}", card)
    if left:
        raise SystemExit(f"card.html keeps {left.group(0)}, a field render.py does not fill")
    # Beside card.html, so the mascot's relative path resolves.
    with tempfile.NamedTemporaryFile("w", suffix=".html", dir=HERE, delete=False) as page:
        page.write(card)
    started = time.time()
    try:
        out.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run([CHROME, "--headless=new", "--disable-gpu", "--hide-scrollbars", "--force-device-scale-factor=1",
                        "--window-size=1200,630", f"--screenshot={out}", Path(page.name).as_uri()],
                       check=True, capture_output=True, timeout=120)
    finally:
        os.unlink(page.name)
    # A run that exits 0 without writing the image drew nothing: say so, so the deploy keeps the checked-in one knowingly.
    if not out.exists() or out.stat().st_size == 0 or out.stat().st_mtime < started - 1:
        return None
    return fields


def main(argv: list[str]) -> int:
    if not 1 <= len(argv) <= 2:
        raise SystemExit(__doc__)
    if len(argv) == 2:
        board = json.loads(Path(argv[1]).read_text())
    else:
        request = urllib.request.Request(RESULTS, headers={"accept": "application/json", "user-agent": "provably.fast-og"})
        with urllib.request.urlopen(request, timeout=30) as response:
            board = json.loads(response.read())
    fields = render(Path(argv[0]), board)
    if fields is None:
        print("no share image drawn: no BLAKE2s circuit, or no Chrome", file=sys.stderr)
        return 1
    print(json.dumps(fields, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

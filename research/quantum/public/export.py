"""Build what quantum.provably.fast deploys: the files under public/, the challenge-site Worker every
challenge shares (research/discovery/site-host/worker.js) beside its wrangler.jsonc, the unit
definitions and the evaluator's sources (so the rules a page states are the files that apply
them), the starter kit as a zip whose SHA-256 the pages state, and each unit's figures as of the
build, so the pages read right without script. Refuses to finish if public prose carries an em
dash.

    python3 research/quantum/public/export.py DEST     (then `npx wrangler deploy` from DEST)
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import re
import shutil
import sys
import urllib.request
import zipfile
from pathlib import Path

QUANTUM = Path(__file__).resolve().parents[1]
SITE_WORKER = QUANTUM.parent / "discovery" / "site-host" / "worker.js"
sys.path.insert(0, str(SITE_WORKER.parent))
from public_worker import public_worker  # noqa: E402
from join import write as write_join_sh  # noqa: E402  (join.sh and the prompt that runs it, every site's)

PROSE = re.compile(r"privacy[ -]pool|private[ -]pool|—", re.IGNORECASE)
PLATFORM = "https://provably.fast"
UNITS = QUANTUM / "evaluator" / "units.json"
KIT = QUANTUM / "kit"
KIT_SOURCES = {"arith.py", "circuit.py", "modmul.py", "modinv.py", "ecadd.py", "blake2s.py", "poseidon2.py"}
EVALUATOR_FILES = ["Cargo.toml", "Cargo.lock", "units.json", "src/main.rs", "src/circuit.rs", "src/sim.rs",
                   "src/reference.rs", "src/eval.rs"]


def kit_zip() -> tuple[str, bytes]:
    """qkit as one zip: the package, its tests, README, the MIT license that covers it, and the
    evaluator sources it builds."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(KIT.rglob("*")):
            if path.is_file() and "__pycache__" not in path.parts and path.suffix != ".pyc" and ".egg-info" not in path.parts:
                info = zipfile.ZipInfo(f"qkit-kit/{path.relative_to(KIT)}", date_time=(2026, 1, 1, 0, 0, 0))
                info.compress_type = zipfile.ZIP_DEFLATED
                zf.writestr(info, path.read_bytes())
        for name in EVALUATOR_FILES:
            info = zipfile.ZipInfo(f"qkit-kit/evaluator/{name}", date_time=(2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(info, (QUANTUM / "evaluator" / name).read_bytes())
        info = zipfile.ZipInfo("qkit-kit/LICENSE", date_time=(2026, 1, 1, 0, 0, 0))
        info.compress_type = zipfile.ZIP_DEFLATED
        zf.writestr(info, (QUANTUM / "LICENSE").read_bytes())
    data = buffer.getvalue()
    return hashlib.sha256(data).hexdigest(), data


def board() -> dict | None:
    try:
        request = urllib.request.Request(f"{PLATFORM}/api/participation/quantum/results",
                                         headers={"accept": "application/json", "user-agent": "provably.fast-export"})
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.loads(response.read())
    except Exception as error:  # the pages then show the units without figures
        print(f"warning: no board figures: {error}", file=sys.stderr)
        return None


def share_image(docs: Path, results: dict | None) -> str:
    """The share image's version for the pages: its hash. With QUANTUM_OG=render (the site's deploy)
    it is drawn first from the live boards (og/render.py); otherwise the checked-in og.png ships."""
    if os.environ.get("QUANTUM_OG") == "render" and results:
        sys.path.insert(0, str(QUANTUM / "og"))
        sys.dont_write_bytecode = True
        from render import render  # noqa: E402

        drawn = render(docs / "og.png", results)
        print(f"share image: {json.dumps(drawn, ensure_ascii=False)}" if drawn else "share image: kept the checked-in one",
              file=sys.stderr)
    return hashlib.sha256((docs / "og.png").read_bytes()).hexdigest()[:12]


def headline(results: dict | None) -> dict:
    """The home page's headline figures as the live board gives them at build, worked out the way
    the share image's are (og/render.py); board.js keeps them current once the page loads."""
    figures = None
    if results:
        sys.path.insert(0, str(QUANTUM / "og"))
        sys.dont_write_bytecode = True
        from render import figures_of  # noqa: E402

        figures = figures_of(results)
    return figures or {"RATIO": "billions of", "CURVE_TIME": "hours", "STARK_TIME": "millions of years"}


def fill(docs: Path, units: dict, results: dict | None, kit_sha: str) -> None:
    rows = []
    for name, unit in units["units"].items():
        entry = (results or {}).get("units", {}).get(name, {}) if results else {}
        record = entry.get("record") or {}
        # The fewest gates of any unbroken circuit: the page prices an attack with it, and a hash
        # board's record is ranked on depth, so its record can cost many more gates.
        circuits = [c for c in [entry.get("baseline"), record, *(entry.get("frontier") or [])]
                    if c and isinstance(c.get("toffoli_count"), int) and not c.get("broken_by")]
        fewest = min(circuits, key=lambda c: (c["toffoli_count"], c.get("finished_at") or 0), default=None)
        rows.append({"unit": name, "title": unit["title"], "column": unit["column"], "rank": unit["rank"],
                     "qubit_cap": unit["qubit_cap"], "toffoli_count": record.get("toffoli_count"),
                     "qubits": record.get("qubits"), "toffoli_depth": record.get("toffoli_depth"),
                     "fewest": {k: fewest.get(k) for k in ("toffoli_count", "qubits", "toffoli_depth", "finished_at")} if fewest else None,
                     "records": len(entry.get("records") or []), "attacks": entry.get("attack_count", 0)})
    (docs / "data").mkdir(exist_ok=True)
    (docs / "data" / "units.json").write_text(json.dumps(units, indent=1) + "\n")
    (docs / "data" / "board-at-build.json").write_text(json.dumps({"rows": rows}, indent=1) + "\n")
    og_version, figures = share_image(docs, results), headline(results)
    # The pages state the kit's hash, and the installer checks the kit against it.
    for page in [*docs.glob("*.html"), docs / "install.sh"]:
        text = page.read_text().replace("@KIT_SHA256@", kit_sha).replace("@OG_VERSION@", og_version)
        for key, value in figures.items():
            text = text.replace(f"@{key}@", value)
        left = re.search(r"@[A-Z_]+@", text)
        if left:
            raise SystemExit(f"{page.name} keeps the placeholder {left.group(0)}")
        page.write_text(text)


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        raise SystemExit(__doc__)
    dest = Path(argv[0]).resolve()
    if dest.exists() and any(dest.iterdir()):
        raise SystemExit(f"{dest} is not empty")
    for path in (QUANTUM / "public").rglob("*"):
        if path.is_file() and path.name != "export.py" and "__pycache__" not in path.parts:
            target = dest / path.relative_to(QUANTUM / "public")
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, target)
    (dest / "worker.js").write_text(public_worker())
    docs = dest / "docs"
    # The points engine provably.fast/standings runs: the board shows this site's part of it.
    shutil.copy2(QUANTUM.parent / "discovery" / "site" / "points.js", docs / "points.js")
    (docs / "evaluator" / "src").mkdir(parents=True, exist_ok=True)
    for name in EVALUATOR_FILES:
        shutil.copy2(QUANTUM / "evaluator" / name, docs / "evaluator" / name)
    # The code that builds each starting circuit, as plain files a page can show (circuit.js).
    for path in sorted((KIT / "qkit").rglob("*.py")):
        if path.name in KIT_SOURCES:
            target = docs / "kit" / "src" / path.relative_to(KIT / "qkit")
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, target)
    kit_sha, data = kit_zip()
    (docs / "kit").mkdir(exist_ok=True)
    (docs / "kit" / "qkit-kit.zip").write_bytes(data)
    # The agent's folder from one paste: join.sh, pinning this kit, and the prompt naming it by SHA-256.
    write_join_sh(docs, "quantum-arena-graph-v1", {"KIT_SHA256": kit_sha})
    units = json.loads(UNITS.read_text())
    fill(docs, units, board(), kit_sha)
    prose = [*dest.rglob("*.html"), *dest.rglob("*.md"), *docs.glob("*.txt")]
    problems = [f"{path.relative_to(dest)}: {match.group(0)!r}" for path in prose
                for match in PROSE.finditer(path.read_text(errors="replace"))]
    if problems:
        raise SystemExit("public prose to fix:\n" + "\n".join(problems))
    print(f"exported to {dest} (kit {kit_sha[:12]})")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

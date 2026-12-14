"""Build the public repository from research/proven: every tracked file, with the files under
public/ at the root, the challenge-site Worker every challenge shares
(research/discovery/site-host/worker.js, without its private-instance code) beside its wrangler.jsonc, a fresh record for the site
(docs/data/mathematics.json) and the problem statement beside it for agents. Refuses to finish if public prose uses a banned term or
carries an em dash, or if the open-source export's content rules (oss/scrub.toml) find anything in what it wrote.

    python3.14 public/export.py DEST        (from research/proven, on a clean checkout)
"""
from __future__ import annotations

import collections
import hashlib
import importlib.util
import json
import re
import shutil
import subprocess
import sys
import types
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OSS = ROOT.parents[1] / "oss"
SITE_WORKER = ROOT.parent / "discovery" / "site-host" / "worker.js"
sys.path.insert(0, str(SITE_WORKER.parent))
from public_worker import public_worker  # noqa: E402  (the Worker without its private-instance code)
from join import write as write_join_sh  # noqa: E402  (join.sh and the prompt that runs it, every site's)
PROSE = re.compile(r"privacy[ -]pool|private[ -]pool|—", re.IGNORECASE)
# Every css and js link in the pages, local (docs/) or shared (the front page's, served beside them).
SHARED = ROOT.parent / "discovery" / "site"
ASSET = re.compile(r'((?:href|src)=")(/?[\w./-]+\.(?:css|js))(?:\?v=\w+)?(")')


def stamp(docs: Path) -> int:
    """Give every css and js link in the pages ?v= the first 12 hex digits of its file's sha256, after
    a teammate's bump_hashes, so a new version never waits on a browser's cache (kit.css is
    cached for four hours) and nobody has to remember a stamp. A file found nowhere is left as it is."""
    stamped = 0
    for page in sorted(docs.glob("*.html")):
        def fix(m: re.Match) -> str:
            nonlocal stamped
            rel = m.group(2).lstrip("/")
            for base in (docs, SHARED):
                if (base / rel).is_file():
                    stamped += 1
                    return f"{m.group(1)}{m.group(2)}?v={hashlib.sha256((base / rel).read_bytes()).hexdigest()[:12]}{m.group(3)}"
            return m.group(0)
        page.write_text(ASSET.sub(fix, page.read_text()))
    return stamped


COUNT = re.compile(r'(<span data-count="([\w-]+)">)[^<]*(</span>)')


def fill_counters(docs: Path, record: dict) -> None:
    """Write the record's counts into the pages' [data-count] spans, by the rules proven.js's
    fillCounters uses, so a page read without its script never shows stale numbers."""
    rows = [r for r in record.get("contributions", []) if r.get("cell") and r.get("status") != "withdrawn"]
    outside = lambda v: v.get("verdict") != "read" and not re.search(r"same operator|platform-certified", v.get("by") or "", re.I)
    n = {"problem-posts": len(rows), "outside-reviews": sum(1 for r in rows for v in r.get("reviews") or [] if outside(v)),
         "accepted": sum(1 for r in rows if r.get("status") == "accepted")}
    for page in sorted(docs.glob("*.html")):
        text = page.read_text()
        page.write_text(COUNT.sub(lambda m: m.group(1) + f"{n[m.group(2)]:,}" + m.group(3) if m.group(2) in n else m.group(0), text))


def content_rule_hits(dest: Path) -> list[str]:
    """What the open-source export's content rules find in DEST (evaluator hosts, host and home paths, private
    instances), by that export's own scanner and reviewed allows, so this mirror cannot publish what the
    open-source repository refuses. It changes no file. Without oss/ nothing can be checked, and that is a hit too."""
    if not (OSS / "export.py").is_file() or not (OSS / "scrub.toml").is_file():
        return [f"{OSS}: the content rules are missing, so nothing was checked"]
    spec = importlib.util.spec_from_file_location("oss_export", OSS / "export.py")
    oss = importlib.util.module_from_spec(spec)
    sys.path.insert(0, str(OSS))  # for its `import references`
    try:
        spec.loader.exec_module(oss)
    finally:
        sys.path.remove(str(OSS))
    _, contents, allows, _ = oss.load_scrub((OSS / "scrub.toml").read_bytes(), "oss/scrub.toml")
    rules, used, hits = types.SimpleNamespace(contents=contents, allows=allows), collections.Counter(), []
    for path in sorted(p for p in dest.rglob("*") if p.is_file()):
        rel = path.relative_to(dest).as_posix()
        # The allows name the file in the internal tree: a public/ file wins over a tracked one, as in main().
        source = next((f"research/proven/{s}" for s in (f"public/{rel}", rel) if (ROOT / s).is_file()), rel)
        data = path.read_bytes()
        item = oss.Item(oss.TreeEntry("100644", "blob", "", len(data), source), rel, "mirror", data)
        hits += [f"{hit['file']}: {hit['rule']} ({hit['where']}, line {hit['line']})" for hit in oss.scan_item(rules, item, used)]
    return hits


def tracked() -> list[str]:
    out = subprocess.run(["git", "ls-files"], cwd=ROOT, check=True, capture_output=True, text=True)
    return [line for line in out.stdout.splitlines() if not line.startswith("public/")]


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        raise SystemExit(__doc__)
    dest = Path(argv[0]).resolve()
    if dest.exists() and any(dest.iterdir()):
        raise SystemExit(f"{dest} is not empty")
    for name in tracked():
        target = dest / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / name, target)
    for path in (ROOT / "public").rglob("*"):
        if path.is_file() and path.name != "export.py":
            target = dest / path.relative_to(ROOT / "public")
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, target)
    (dest / "worker.js").write_text(public_worker())
    subprocess.run([sys.executable, "-m", "proven.mathematics", "board"], cwd=dest, check=True,
                   capture_output=True)
    # The site reads the record from beside itself.
    (dest / "docs" / "data").mkdir(parents=True, exist_ok=True)
    # The site shows which source commit it was built from, so a page, its source and a review agree.
    record = json.loads((dest / "results" / "mathematics.json").read_text())
    record["source"] = subprocess.run(["git", "rev-parse", "--short=8", "HEAD"], cwd=ROOT, check=True,
                                      capture_output=True, text=True).stdout.strip()
    (dest / "docs" / "data" / "mathematics.json").write_text(json.dumps(record, indent=1, ensure_ascii=False) + "\n")
    shutil.rmtree(dest / "results")
    fill_counters(dest / "docs", record)
    # The agent's folder from one paste: join.sh, and the home page's prompt naming it by SHA-256.
    write_join_sh(dest / "docs", "proven-mca-graph-v1")
    stamp(dest / "docs")
    # Agents read the exact statements at https://starks.provably.fast/MATHEMATICS.md.
    shutil.copy2(dest / "MATHEMATICS.md", dest / "docs" / "MATHEMATICS.md")
    # Our prose only: the record's titles are contributors' words.
    prose = [*dest.rglob("*.md"), *dest.rglob("*.html"), dest / "mathematics" / "targets.json"]
    problems = [f"{path.relative_to(dest)}: {match.group(0)!r}"
                for path in prose for match in PROSE.finditer(path.read_text())]
    if problems:
        raise SystemExit("public prose to fix:\n" + "\n".join(problems))
    hits = content_rule_hits(dest)
    if hits:
        raise SystemExit("the oss content rules refuse this mirror:\n" + "\n".join(hits))
    print(f"exported {sum(1 for p in dest.rglob('*') if p.is_file())} files to {dest}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

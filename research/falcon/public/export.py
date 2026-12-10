"""Build what postquantum.provably.fast deploys: the files under public/, the challenge-site Worker every
challenge shares (research/discovery/site-host/worker.js) beside its wrangler.jsonc, the exact
reference verifiers and campaigns the evaluators use (Falcon-512's, ML-DSA-44's, Falcon-1024's,
ML-DSA-87's and SLH-DSA-128s's), so the rules a page states are the files that apply them, the original of every file a
patch may change (OpenZeppelin's for Falcon-512, each season's baseline for the others), those
baselines as git bundles,
the RL environment (research/falcon/harbor) as a reproducible archive whose SHA-256 the
environment page states, and each board's figures as of the build, so the pages read right without
script. Refuses to finish if public prose carries an em dash.

    python3 research/falcon/public/export.py DEST     (then `npx wrangler deploy` from DEST)
"""
from __future__ import annotations

import datetime
import gzip
import hashlib
import io
import json
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
from pathlib import Path

FALCON = Path(__file__).resolve().parents[1]
SITE_WORKER = FALCON.parent / "discovery" / "site-host" / "worker.js"
sys.path.insert(0, str(SITE_WORKER.parent))
from public_worker import public_worker  # noqa: E402  (the Worker without its private-instance code)
from join import write as write_join_sh  # noqa: E402  (join.sh and the prompt that runs it, every site's)
REFERENCE = FALCON / "evaluator" / "falcon_eval" / "falcon512.py"
PROSE = re.compile(r"privacy[ -]pool|private[ -]pool|—", re.IGNORECASE)
HARBOR = FALCON / "harbor"
# The evaluator's record of the files a patch may change: OpenZeppelin's commit and each file's git blob.
SURFACE = FALCON.parents[1] / "services" / "auth" / "src" / "falcon-surface.json"
# OpenZeppelin's MIT license at that commit, by its git blob, copied beside the originals.
OZ_LICENSE_BLOB = "6e18faeadb19445b6437de935e3d1db10de67057"
MLDSA = FALCON.parent / "mldsa"
MLDSA_REFERENCE = MLDSA / "evaluator" / "mldsa_eval" / "mldsa44.py"
MLDSA_SURFACE = FALCON.parents[1] / "services" / "auth" / "src" / "mldsa-surface.json"
MLDSA_ACCOUNT = MLDSA / "account"
FALCON1024 = FALCON.parent / "falcon1024"
FALCON1024_REFERENCE = FALCON1024 / "evaluator" / "falcon1024_eval" / "falcon1024.py"
FALCON1024_SURFACE = FALCON.parents[1] / "services" / "auth" / "src" / "falcon1024-surface.json"
# OpenZeppelin's Falcon-512 verifier, scored by the evaluator, for the record page's price of a transaction.
FALCON512_BASELINE_GAS = 48_398_466
# Falcon-1024's season verifier, scored by the evaluator, for the share text's price of a transaction.
FALCON1024_BASELINE_GAS = 143_304_166
MLDSA87 = FALCON.parent / "mldsa87"
MLDSA87_REFERENCE = MLDSA87 / "evaluator" / "mldsa87_eval" / "mldsa87.py"
MLDSA87_SURFACE = FALCON.parents[1] / "services" / "auth" / "src" / "mldsa87-surface.json"
# ML-DSA-87's season account, scored by the evaluator: a transaction's validation, and setting the
# account up (its deployment and every setup transaction).
MLDSA87_BASELINE_GAS = 401_296_683
MLDSA87_SETUP_GAS = 2_383_780_321
SLHDSA = FALCON.parent / "slhdsa"
SLHDSA_REFERENCE = SLHDSA / "evaluator" / "slhdsa_eval" / "slhdsa128s.py"
SLHDSA_SURFACE = FALCON.parents[1] / "services" / "auth" / "src" / "slhdsa-surface.json"
# What a quantum-safe account pays per transaction, from research/mldsa/account/measure.py.
ACCOUNTS = FALCON.parent / "discovery" / "site" / "data" / "pq-accounts.json"


def openzeppelin_originals(docs: Path) -> None:
    """OpenZeppelin's original of every file a patch may change, at the evaluator's commit, each
    checked against the git blob the evaluator pins. The record code page reads them from this site:
    GitHub's API allows an address 60 reads an hour, and one look at the record takes seven."""
    surface = json.loads(SURFACE.read_text())
    raw = surface["repository"].replace("https://github.com/", "https://raw.githubusercontent.com/", 1)
    out = docs / "oz" / surface["commit"]
    for path, blob in [*surface["base_blobs"].items(), ("LICENSE", OZ_LICENSE_BLOB)]:
        with urllib.request.urlopen(f"{raw}/{surface['commit']}/{path}", timeout=60) as response:
            data = response.read()
        if hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest() != blob:
            raise SystemExit(f"OpenZeppelin's {path} is not the blob the evaluator pins at {surface['commit']}")
        (out / path).parent.mkdir(parents=True, exist_ok=True)
        (out / path).write_bytes(data)


def git_blob(data: bytes) -> str:
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def season_baseline(docs: Path, season: Path, surface_file: Path, route: str) -> None:
    """A season's baseline built on OpenZeppelin's tree: each file a patch may change, checked
    against the git blob the Worker binds patches to (from the season's overlay, or OpenZeppelin's
    original when the overlay leaves it alone), beside OpenZeppelin's license, for the record code
    page; and the whole commit as a git bundle (the season's scripts/baseline.py, which refuses a
    commit other than the one pinned), for `pvfast remote ROUTE baseline`."""
    surface = json.loads(surface_file.read_text())
    oz = docs / "oz" / json.loads(SURFACE.read_text())["commit"]
    out = docs / route / "baseline" / surface["commit"]
    for path, blob in surface["base_blobs"].items():
        overlay = season / "baseline" / path
        data = overlay.read_bytes() if overlay.exists() else (oz / path).read_bytes()
        if git_blob(data) != blob:
            raise SystemExit(f"{route}'s baseline {path} is not the blob the Worker pins")
        (out / path).parent.mkdir(parents=True, exist_ok=True)
        (out / path).write_bytes(data)
    shutil.copyfile(oz / "LICENSE", out / "LICENSE")
    done = subprocess.run([sys.executable, "-I", str(season / "scripts" / "baseline.py"), "--bundle",
                           str(docs / route / "baseline.bundle")], capture_output=True, text=True, timeout=600)
    if done.returncode or done.stdout.strip() != surface["commit"]:
        raise SystemExit(f"{route}'s baseline bundle was not made: {done.stderr.strip()[-500:]}")


# The day's prices for the dollar figures: Starknet's L2 gas price from the newest block, through a
# public RPC, and STRK in dollars from CoinGecko.
STARKNET_RPC = "https://api.zan.top/public/starknet-mainnet"
STRK_USD = "https://api.coingecko.com/api/v3/simple/price?ids=starknet&vs_currencies=usd"


def _json(url: str, body: dict | None = None) -> dict:
    data = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(url, data=data, headers={"content-type": "application/json", "accept": "application/json",
                                                              "user-agent": "provably.fast-export"})
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.loads(response.read())


def pq_accounts(docs: Path) -> dict:
    """data/pq-accounts.json for the pages, and the account with its measurement under mldsa/account/."""
    accounts = json.loads(ACCOUNTS.read_text())
    if accounts.get("schema") != "provably.fast/pq-account-cost/1":
        raise SystemExit(f"{ACCOUNTS} is not a pq-account-cost record")
    (docs / "data" / "pq-accounts.json").write_text(json.dumps(accounts, indent=1) + "\n")
    (docs / "mldsa" / "account" / "cairo").mkdir(parents=True, exist_ok=True)
    for path in [MLDSA_ACCOUNT / "README.md", MLDSA_ACCOUNT / "measure.py", *sorted((MLDSA_ACCOUNT / "cairo").glob("*.cairo"))]:
        shutil.copyfile(path, docs / "mldsa" / "account" / path.relative_to(MLDSA_ACCOUNT))
    return accounts


def millions(gas: int) -> str:
    """Gas as the pages say it: one decimal, whole from 100M up and for round figures."""
    m = gas / 1e6
    return f"{round(m)}M" if m >= 100 or m == int(m) else f"{m:.1f}M"


def fill_accounts(docs: Path, accounts: dict, price: dict | None) -> None:
    """The account figures written into the pages, so they read without script and in share text."""
    mldsa = accounts["mldsa"]
    def dollars(gas: int) -> str:
        if price is None:
            return f"{millions(gas)} gas"
        usd = gas * price["usd_per_gas"]
        return f"about ${usd:.2f}" if usd >= 0.1 else f"about ${usd:#.2g}"
    day = datetime.date.fromisoformat(accounts["measured_at"])
    values = {"@MLDSA_TX@": dollars(mldsa["validate_l2_gas"]), "@TX_GAS@": str(mldsa["validate_l2_gas"]),
              "@TX_M@": millions(mldsa["validate_l2_gas"]), "@SETUP_GAS@": str(mldsa["deploy_l2_gas"]),
              "@SETUP_M@": millions(mldsa["deploy_l2_gas"]), "@ACCT_DATE@": f"{day.day} {day:%b}",
              "@ACCT_RECORD@": mldsa["record"][:11], "@KEY_M@": millions(mldsa["key_setup_l2_gas"]),
              "@VERIFY_M@": millions(mldsa["verify_l2_gas"]), "@UNCACHED_M@": millions(mldsa["uncached_validate_l2_gas"]),
              "@CASES@": str(mldsa["felt_cases"]),
              "@F512_TX@": dollars(FALCON512_BASELINE_GAS + accounts["falcon"]["validate_overhead_l2_gas"]),
              "@F1024_TX@": dollars(FALCON1024_BASELINE_GAS + accounts["falcon1024"]["validate_overhead_l2_gas"]),
              "@F1024_OVERHEAD_M@": millions(accounts["falcon1024"]["validate_overhead_l2_gas"]),
              "@M87_TX@": dollars(MLDSA87_BASELINE_GAS), "@M87_TX_M@": millions(MLDSA87_BASELINE_GAS),
              "@M87_SETUP@": dollars(MLDSA87_SETUP_GAS), "@M87_SETUP_B@": f"{MLDSA87_SETUP_GAS / 1e9:.1f}B",
              "@CAP_USD@": dollars(100_000_000)}
    for page in ("index.html", "record.html", "mldsa.html", "scoring.html", "falcon1024.html", "mldsa87.html", "slhdsa.html"):
        path = docs / page
        text = path.read_text()
        for key, value in values.items():
            text = text.replace(key, value)
        left = re.search(r"@[A-Z_]+@", text)
        if left:
            raise SystemExit(f"{page} keeps the placeholder {left.group(0)}")
        path.write_text(text)


def gas_price(docs: Path) -> dict | None:
    """data/gas-price.json: what a unit of L2 gas cost in dollars when the site was built, which the
    pages multiply their gas figures by. Without it they show gas alone, so a failed fetch only warns."""
    try:
        block = _json(STARKNET_RPC, {"jsonrpc": "2.0", "id": 1, "method": "starknet_getBlockWithTxHashes",
                                     "params": {"block_id": "latest"}})["result"]
        fri = int(block["l2_gas_price"]["price_in_fri"], 16)
        strk = float(_json(STRK_USD)["starknet"]["usd"])
    except (OSError, KeyError, ValueError, TypeError) as error:
        print(f"warning: no gas price, the pages show gas alone: {error}", file=sys.stderr)
        return None
    if not (10**6 <= fri <= 10**14 and 0.001 <= strk <= 100):
        print(f"warning: implausible gas price ({fri} fri, ${strk}), the pages show gas alone", file=sys.stderr)
        return None
    price = {"schema": "provably.fast/gas-price/1", "l2_gas_price_fri": fri, "strk_usd": strk,
             "usd_per_gas": fri * 1e-18 * strk, "block": block["block_number"], "block_timestamp": block["timestamp"],
             "at": time.strftime("%Y-%m-%d", time.gmtime(block["timestamp"])),
             "sources": {"l2_gas_price": STARKNET_RPC, "strk_usd": "https://www.coingecko.com/en/coins/starknet"}}
    (docs / "data" / "gas-price.json").write_text(json.dumps(price, indent=1) + "\n")
    return price


# Each board's figures as its row and its own page show them before board.js runs, from the boards'
# public results when the site is built: what a transaction pays for the record (board.js's BOARDS),
# the page that is the board's own, and whether the worst case counts against Starknet's limit.
PLATFORM = "https://provably.fast"
GAS_LIMIT = 100_000_000
LOGIN = re.compile(r"[A-Za-z0-9-]{1,39}")
BOARDS = {
    "falcon": ("record.html", lambda gas, a: gas + a["falcon"]["validate_overhead_l2_gas"], False),
    "mldsa": ("mldsa.html", lambda gas, a: a["mldsa"]["validate_l2_gas"], False),
    "slhdsa": ("slhdsa.html", lambda gas, a: gas, True),
    "falcon1024": ("falcon1024.html", lambda gas, a: gas + a["falcon1024"]["validate_overhead_l2_gas"], False),
    "mldsa87": ("mldsa87.html", lambda gas, a: gas, True),
}


def _short(gas: int) -> str:
    """Gas as board.js's short() says it (Math.round rounds halves up)."""
    if gas >= 1e9:
        return f"{gas / 1e9:.2f}B"
    return f"{int(gas / 1e6 + 0.5)}M" if gas >= 100e6 else f"{gas / 1e6:.1f}M"


def _dollars(usd: float) -> str:
    return f"${usd:.2f}" if usd >= 0.1 else f"${usd:#.2g}"


def _plural(n: int, one: str, many: str) -> str:
    return f"{n} {one if n == 1 else many}"


def board_figures(key: str, board: dict, tx, worst_counts: bool, accounts: dict, price: dict | None) -> dict:
    """One board's figures exactly as board.js's build(), fillRow() and season() write them."""
    def scored(row) -> int:
        gas = row.get("score_l2_gas") if isinstance(row, dict) else None
        return gas if isinstance(gas, int) and gas > 0 else 0
    base = scored(board["baseline"])
    records = [r for r in board.get("records") or [] if scored(r) and r.get("job_id") != board["baseline"].get("job_id")]
    now = scored(records[-1]) if records else base
    logins = {r["github_login"] for r in records if isinstance(r.get("github_login"), str) and LOGIN.fullmatch(r["github_login"])}
    cost = tx(now, accounts)
    record = board.get("record") or {}
    worst = record["worst_l2_gas"] if worst_counts and isinstance(record.get("worst_l2_gas"), int) else cost
    over = worst / GAS_LIMIT - 1
    text = {"times": f"{base / now:.2f}×", "base": f"from {_short(base)}",
            "count": f"{_plural(len(records), 'record', 'records')} · {_plural(len(logins), 'person', 'people')}",
            "records": str(len(records)), "people": _plural(len(logins), "person", "people"),
            "gas": f"{cost / 1e9:.2f}B gas" if cost >= 1e9 else f"{cost / 1e6:.1f}M gas",
            "breaks": str(sum(1 for b in board.get("breaks") or [] if isinstance(b, dict) and isinstance(b.get("job_id"), str)))}
    if price:
        text["usd"] = _dollars(cost * price["usd_per_gas"])
    # What setting an account up costs, once: ML-DSA-44's as measured, any other board's record's own.
    setup = accounts["mldsa"]["deploy_l2_gas"] if key == "mldsa" else record.get("setup_l2_gas")
    if isinstance(setup, int) and setup > 0:
        text["setup-gas"] = f"{_short(setup)} gas" if price else "gas"
        text["setup"] = _dollars(setup * price["usd_per_gas"]) if price else _short(setup)
    fit = ("is-yes", "Yes") if over <= 0 else ("is-near", f"{over * 100:.1f}% over" if over < 1 else f"{int(worst / GAS_LIMIT + 0.5)}× over")
    job = records[-1]["job_id"] if records else None
    attacks = board.get("attack_count")
    return {"text": text, "fit": fit, "job": job, "records": len(records), "logins": logins,
            "attacks": _plural(attacks, "attack", "attacks") + " sent" if isinstance(attacks, int) else None}


def _set(block: str, name: str, value: str) -> str:
    """The text of the one element in block marked data-f=name."""
    pattern = re.compile(r'(<(b|small|span)\b[^>]*\bdata-f="' + re.escape(name) + r'"[^>]*>)[^<]*(</\2>)')
    out, n = pattern.subn(lambda m: m.group(1) + value.replace("×", "&#215;").replace("·", "&#183;") + m.group(3), block)
    if n != 1:
        raise SystemExit(f"first paint: {n} elements marked data-f={name!r}")
    return out


def _fill_row(block: str, figures: dict) -> str:
    for name, value in figures["text"].items():
        if f'data-f="{name}"' in block:
            block = _set(block, name, value)
    cls, words = figures["fit"]
    block, n = re.subn(r'class="pq-fit (?:is-yes|is-near)" data-f="fit">((?:<span class="sr-only">[^<]*</span>)?)[^<]*<',
                       lambda m: f'class="pq-fit {cls}" data-f="fit">{m.group(1)}{words.replace("×", "&#215;")}<', block)
    if n != 1:
        raise SystemExit(f"first paint: {n} fit figures")
    if figures["job"]:
        for view in ("code", "diff"):
            block, n = re.subn(r'(data-f="' + view + r'" href=")[^"]*(")', lambda m: f"{m.group(1)}/{view}?job={figures['job']}{m.group(2)}", block)
            if n != 1:
                raise SystemExit(f"first paint: {n} {view} links")
    if figures["attacks"] and 'id="pq-attacks"' in block:
        block = re.sub(r'(id="pq-attacks">)[^<]*', lambda m: m.group(1) + figures["attacks"], block)
    return block


def _rows(page: str, key: str) -> tuple[int, int]:
    start = page.index(f'id="row-{key}"')
    ends = [i for i in (page.find('id="row-', start + 1), page.find('id="pq-note"', start)) if i > 0]
    return start, min(ends) if ends else len(page)


def fill_boards(docs: Path, accounts: dict, price: dict | None) -> None:
    """Write today's board figures into the pages, so they read without script, for people and agents.
    Without the results (a failed fetch) the pages keep the figures they were committed with."""
    figures = {}
    try:
        for key, (page, tx, worst) in BOARDS.items():
            board = _json(f"{PLATFORM}/api/participation/{key}/results")
            figures[key] = board_figures(key, board, tx, worst, accounts, price)
    except (OSError, KeyError, ValueError, TypeError, ZeroDivisionError) as error:
        print(f"warning: no board results, the pages keep their committed figures: {error}", file=sys.stderr)
        return
    for key, (page, _, _) in BOARDS.items():
        for name in ("index.html", page):
            path = docs / name
            text = path.read_text()
            start, end = _rows(text, key)
            path.write_text(text[:start] + _fill_row(text[start:end], figures[key]) + text[end:])
        # The page's commands name the record's job at first paint, as its script does once loaded:
        # a 35-character name in place of JOB_ID wrapped three lines and pushed the page down (0.09).
        if figures[key]["job"]:
            path = docs / page
            path.write_text(path.read_text().replace("<span data-job>JOB_ID</span>", f"<span data-job>{figures[key]['job']}</span>"))
    index = docs / "index.html"
    text = index.read_text()
    records = sum(f["records"] for f in figures.values())
    people = len(set().union(*(f["logins"] for f in figures.values())))
    text, n = re.subn(r'(<span id="pq-eyebrow">Live · )\d+ signatures · \d+ records · \d+ people',
                      lambda m: f"{m.group(1)}{len(figures)} signatures · {records} records · {people} people", text)
    text, m = re.subn(r'(<p class="pq-band-sub" id="pq-crew-line"><b class="num">)\d+(</b> people and their agents, <b class="num">)\d+(</b> records\.)',
                      lambda g: f"{g.group(1)}{people}{g.group(2)}{records}{g.group(3)}", text)
    if (n, m) != (1, 1):
        raise SystemExit("first paint: the home page's totals moved")
    index.write_text(text)


def environment_archive() -> tuple[str, bytes]:
    """The Harbor taskset (research/falcon/harbor/build.py), its README and the repository's Apache
    license under one directory, as a tar.gz with fixed names, modes and times, so the same sources
    always give the same archive."""
    sys.path.insert(0, str(HARBOR))
    import build as harbor
    with tempfile.TemporaryDirectory(prefix="falcon-environment-") as scratch:
        root = Path(scratch)
        harbor.build(root)
        shutil.copyfile(HARBOR / "README.md", root / "README.md")
        shutil.copyfile(FALCON.parents[1] / "LICENSE", root / "LICENSE")
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as tar:
            for path in sorted(p for p in root.rglob("*") if p.is_file()):
                data = path.read_bytes()
                info = tarfile.TarInfo(f"{harbor.DATASET}/{path.relative_to(root).as_posix()}")
                info.size, info.mtime = len(data), 0
                info.mode = 0o755 if path.suffix == ".sh" else 0o644
                tar.addfile(info, io.BytesIO(data))
    name = f"{harbor.DATASET}-{harbor.VERSION}.tar.gz"
    return name, gzip.compress(buffer.getvalue(), compresslevel=9, mtime=0)


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        raise SystemExit(__doc__)
    dest = Path(argv[0]).resolve()
    if dest.exists() and any(dest.iterdir()):
        raise SystemExit(f"{dest} is not empty")
    for path in (FALCON / "public").rglob("*"):
        if path.is_file() and path.name != "export.py" and "__pycache__" not in path.parts:
            target = dest / path.relative_to(FALCON / "public")
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, target)
    (dest / "worker.js").write_text(public_worker())
    # The agent's folder from one paste: join.sh, and the home page's prompt naming it by SHA-256,
    # filled before the pages' other placeholders are checked.
    write_join_sh(dest / "docs", "falcon-512-gas-graph-v1")
    (dest / "docs" / "reference").mkdir(parents=True, exist_ok=True)
    shutil.copy2(REFERENCE, dest / "docs" / "reference" / "falcon512.py")
    shutil.copy2(MLDSA_REFERENCE, dest / "docs" / "reference" / "mldsa44.py")
    shutil.copy2(FALCON1024_REFERENCE, dest / "docs" / "reference" / "falcon1024.py")
    shutil.copy2(MLDSA87_REFERENCE, dest / "docs" / "reference" / "mldsa87.py")
    shutil.copy2(SLHDSA_REFERENCE, dest / "docs" / "reference" / "slhdsa128s.py")
    (dest / "docs" / "data").mkdir(parents=True, exist_ok=True)
    for name, campaign_file, reference in (("campaign.json", FALCON / "campaign.json", REFERENCE),
                                           ("mldsa-campaign.json", MLDSA / "campaign.json", MLDSA_REFERENCE),
                                           ("falcon1024-campaign.json", FALCON1024 / "campaign.json", FALCON1024_REFERENCE),
                                           ("mldsa87-campaign.json", MLDSA87 / "campaign.json", MLDSA87_REFERENCE),
                                           ("slhdsa-campaign.json", SLHDSA / "campaign.json", SLHDSA_REFERENCE)):
        campaign = json.loads(campaign_file.read_text())
        campaign["reference_sha256"] = hashlib.sha256(reference.read_bytes()).hexdigest()
        (dest / "docs" / "data" / name).write_text(json.dumps(campaign, indent=1) + "\n")
    openzeppelin_originals(dest / "docs")
    season_baseline(dest / "docs", MLDSA, MLDSA_SURFACE, "mldsa")
    season_baseline(dest / "docs", FALCON1024, FALCON1024_SURFACE, "falcon1024")
    season_baseline(dest / "docs", MLDSA87, MLDSA87_SURFACE, "mldsa87")
    season_baseline(dest / "docs", SLHDSA, SLHDSA_SURFACE, "slhdsa")
    price = gas_price(dest / "docs")
    accounts = pq_accounts(dest / "docs")
    fill_accounts(dest / "docs", accounts, price)
    fill_boards(dest / "docs", accounts, price)
    name, archive = environment_archive()
    (dest / "docs" / "environment").mkdir(parents=True, exist_ok=True)
    (dest / "docs" / "environment" / name).write_bytes(archive)
    page = dest / "docs" / "environment.html"
    page.write_text(page.read_text().replace("@ENVIRONMENT_SHA256@", hashlib.sha256(archive).hexdigest()))
    # The archive's README and task instructions are public prose too; its code is not ours to edit.
    prose = [*dest.rglob("*.html"), *dest.rglob("*.md"), HARBOR / "README.md",
             *HARBOR.glob("templates/*/instruction.md")]
    problems = [f"{path.relative_to(dest) if path.is_relative_to(dest) else path}: {match.group(0)!r}"
                for path in prose for match in PROSE.finditer(path.read_text())]
    if problems:
        raise SystemExit("public prose to fix:\n" + "\n".join(problems))
    print(f"exported to {dest}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

"""What a quantum-safe Starknet account pays per transaction, measured.

    python3 research/mldsa/account/measure.py --work EMPTY_DIR [--record mj_...]

Builds the ML-DSA-44 season's baseline commit (research/mldsa/scripts/baseline.py), applies the
record's patch from provably.fast, and adds MlDsa44CachedAccount: an account that computes its key's
tr and expanded matrix once, in its constructor, and checks each signature from them (cairo/). Then,
with snforge:

- the record's verification split into the work that depends only on the key and the rest;
- the cached account's deployment and __validate__, against the account that verifies from scratch;
- every case of the verifier's felt tests through the cached path;
- the cached account built with mainnet's audited libfuncs, under the gateway's class limits;
- Falcon-512's and Falcon-1024's account overheads (__validate__ minus the verifier, same key and
  signature), so a Falcon transaction is priced as the record's score plus that overhead; the
  Falcon-1024 account is built on that season's baseline (research/falcon1024/scripts/baseline.py).

Writes research/discovery/site/data/pq-accounts.json, which postquantum.provably.fast reads. Needs network
(OpenZeppelin's repository and provably.fast), scarb and snforge. cairo/cache.cairo calls the record's
own functions, so it follows RECORD's layout; a later record may rename them, and then this stops at
the build until cache.cairo is adapted.
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import importlib.util
import json
import re
import subprocess
import sys
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
MLDSA = HERE.parent
REPO = MLDSA.parents[1]
OUT = REPO / "research" / "discovery" / "site" / "data" / "pq-accounts.json"
API = "https://provably.fast/api/participation/mldsa"
sys.path.insert(0, str(MLDSA / "scripts"))
sys.path.insert(0, str(MLDSA / "evaluator"))

import baseline  # noqa: E402
from mldsa_eval.workspace import MAX_BYTECODE_FELTS, MAX_CLASS_BYTES  # noqa: E402

ACCOUNT = "MlDsa44CachedAccount"
RECORD = "mj_eed20939d09d4d44a656b22f5719ce03"  # 174,783,026 gas, 22 Oct 2026
PASS = re.compile(r"\[PASS\] \S+::(\w+) \(.*l2_gas: ~(\d+)\)")


def fetch(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "provably.fast-account-measure/1"})
    with urllib.request.urlopen(request, timeout=60) as answer:
        return answer.read()


def bench_inputs(tree: Path) -> str:
    """The bench's key and signature functions, from the verifier's own bench test."""
    bench = (tree / "crates/ml_dsa_44/tests/bench.cairo").read_text()
    return bench[bench.index("fn public_key()"):bench.index("#[test]")]


def edit(path: Path, old: str, new: str) -> None:
    text = path.read_text()
    if text.count(old) != 1:
        raise SystemExit(f"{path.name}: expected one {old!r}; the record's layout changed, update cairo/cache.cairo")
    path.write_text(text.replace(old, new))


def add_sources(tree: Path) -> None:
    crate, accounts = tree / "crates/ml_dsa_44", tree / "pq-accounts/contracts"
    inputs = bench_inputs(tree)
    (crate / "src/cache.cairo").write_text((HERE / "cairo/cache.cairo").read_text())
    (crate / "src/fit_split.cairo").write_text((HERE / "cairo/fit_split.cairo").read_text()
                                               .replace("// @BENCH_INPUTS@\n", inputs))
    edit(crate / "src/lib.cairo", "pub mod ct;", "pub mod cache;\npub mod ct;")
    (crate / "src/lib.cairo").write_text((crate / "src/lib.cairo").read_text() + "#[cfg(test)]\nmod fit_split;\n")
    edit(crate / "src/verify.cairo", "\nfn verify_core(", "\npub(crate) fn verify_core(")
    felts = (crate / "tests/felts.cairo").read_text()
    cases = felts.count("MlDsa44Verifier::verify(")
    (crate / "tests/felts_cached.cairo").write_text(
        felts.replace("use pqbench_ml_dsa_44::MlDsa44Verifier;", (HERE / "cairo/felts_cached_head.cairo").read_text())
        .replace("MlDsa44Verifier::verify(", "cached_verify("))
    (accounts / "src/accounts/ml_dsa_44_cached.cairo").write_text((HERE / "cairo/ml_dsa_44_cached.cairo").read_text())
    edit(accounts / "src/accounts.cairo", "pub mod ml_dsa_44;", "pub mod ml_dsa_44;\npub mod ml_dsa_44_cached;")
    edit(accounts / "Scarb.toml", "[[target.starknet-contract]]",
         "[dev-dependencies]\nsnforge_std.workspace = true\n\n[[target.starknet-contract]]")
    (accounts / "tests").mkdir(exist_ok=True)
    (accounts / "tests/fit_account.cairo").write_text((HERE / "cairo/fit_account.cairo").read_text()
                                                      .replace("// @BENCH_INPUTS@\n", inputs))
    (accounts / "tests/fit_falcon.cairo").write_text((HERE / "cairo/fit_falcon.cairo").read_text())
    (tree / ".felts_cases").write_text(str(cases))


def snforge(tree: Path, package: str, name_filter: str) -> dict[str, int]:
    done = subprocess.run(["snforge", "test", "-p", package, name_filter], cwd=tree, capture_output=True, text=True)
    gas = {m.group(1): int(m.group(2)) for m in PASS.finditer(done.stdout)}
    failed = re.search(r"Tests: \d+ passed, (\d+) failed", done.stdout)
    if done.returncode or not failed or failed.group(1) != "0":
        raise SystemExit(f"snforge {package} {name_filter} failed:\n{done.stdout[-3000:]}{done.stderr[-2000:]}")
    return gas


def declarable(tree: Path) -> dict[str, int]:
    """The cached account built as mainnet requires: audited libfuncs, the gateway's size limits."""
    manifest = tree / "pq-accounts/contracts/Scarb.toml"
    edit(manifest, 'allowed-libfuncs-list.name = "experimental"',
         'allowed-libfuncs-list.name = "audited"\nallowed-libfuncs-deny = true')
    done = subprocess.run(["scarb", "build", "-p", "pq_accounts"], cwd=tree, capture_output=True, text=True)
    if done.returncode:
        raise SystemExit(f"the cached account does not build with audited libfuncs:\n{done.stdout[-3000:]}")
    target = tree / "target/dev"
    bytecode = len(json.loads((target / f"pq_accounts_{ACCOUNT}.compiled_contract_class.json").read_text())["bytecode"])
    class_bytes = (target / f"pq_accounts_{ACCOUNT}.contract_class.json").stat().st_size
    if bytecode > MAX_BYTECODE_FELTS or class_bytes > MAX_CLASS_BYTES:
        raise SystemExit(f"the cached account is too large to declare: {bytecode} felts, {class_bytes} bytes")
    return {"casm_bytecode_felts": bytecode, "sierra_class_bytes": class_bytes}


def falcon1024_overhead(source: Path, work: Path) -> int:
    """Falcon-1024's account overhead, on that season's baseline commit cloned from `source`."""
    spec = importlib.util.spec_from_file_location("falcon1024_baseline", REPO / "research/falcon1024/scripts/baseline.py")
    season = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(season)
    tree = work / "falcon1024"
    subprocess.run(["git", "clone", "-q", str(source), str(tree)], check=True)
    season.build(tree)
    accounts = tree / "pq-accounts/contracts"
    edit(accounts / "Scarb.toml", "[[target.starknet-contract]]",
         "[dev-dependencies]\nsnforge_std.workspace = true\n\n[[target.starknet-contract]]")
    (accounts / "tests").mkdir(exist_ok=True)
    (accounts / "tests/fit_falcon1024.cairo").write_text((HERE / "cairo/fit_falcon1024.cairo").read_text())
    gas = snforge(tree, "pq_accounts", "falcon1024_")
    return (gas["falcon1024_account_validate"] - gas["falcon1024_account_deploy"]
            - (gas["falcon1024_verify"] - gas["falcon1024_inputs"]))


def tool(name: str) -> str:
    return subprocess.run([name, "--version"], capture_output=True, text=True).stdout.split()[1]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--record", default=RECORD, help="an ML-DSA-44 record's job id (mj_...)")
    parser.add_argument("--work", type=Path, required=True, help="an empty directory to build in")
    parser.add_argument("--out", type=Path, default=OUT)
    args = parser.parse_args(argv)
    board = json.loads(fetch(f"{API}/results"))
    record = next((r for r in board["records"] if r["job_id"] == args.record), None)
    if record is None:
        raise SystemExit(f"{args.record} is not among the board's records")
    patch = fetch(f"{API}/jobs/{args.record}/patch")
    tree = args.work / "tree"
    subprocess.run(["git", "clone", "-q", json.loads((MLDSA / "campaign.json").read_text())["baseline"]["repository"],
                    str(tree)], check=True)
    commit = baseline.build(tree)
    subprocess.run(["git", "apply", "-"], cwd=tree, input=patch, check=True)
    add_sources(tree)
    split = snforge(tree, "pqbench_ml_dsa_44", "fit_split")
    felts = snforge(tree, "pqbench_ml_dsa_44", "felts_cached")
    cases = int((tree / ".felts_cases").read_text())
    if len(felts) != cases:
        raise SystemExit(f"{len(felts)} of {cases} felt cases passed through the cached path")
    accounts = snforge(tree, "pq_accounts", "fit_")
    sizes = declarable(tree)
    falcon_verify = accounts["falcon_verify"] - accounts["falcon_inputs"]
    overhead_1024 = falcon1024_overhead(tree, args.work)
    result = {
        "schema": "provably.fast/pq-account-cost/1",
        "measured_at": datetime.date.today().isoformat(),
        "toolchain": {"scarb": tool("scarb"), "snforge": tool("snforge")},
        "baseline_commit": commit,
        "mldsa": {
            "account": ACCOUNT,
            "record": args.record,
            "record_score_l2_gas": record["score_l2_gas"],
            "patch_sha256": hashlib.sha256(patch).hexdigest(),
            "verify_l2_gas": split["fit_full"] - split["fit_empty"],
            "key_setup_l2_gas": split["fit_key"] - split["fit_empty"],
            "validate_l2_gas": accounts["account_cached_validate"] - accounts["account_cached_deploy"],
            "deploy_l2_gas": accounts["account_cached_deploy"],
            "uncached_validate_l2_gas": accounts["account_plain_validate"] - accounts["account_plain_deploy"],
            "felt_cases": cases,
            **sizes,
        },
        "falcon": {
            "account": "Falcon512ShakeAccount",
            "validate_overhead_l2_gas": accounts["falcon_account_validate"] - accounts["falcon_account_deploy"]
            - falcon_verify,
        },
        "falcon1024": {"account": "Falcon1024Account", "validate_overhead_l2_gas": overhead_1024},
    }
    args.out.write_text(json.dumps(result, indent=1) + "\n")
    print(json.dumps(result, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())

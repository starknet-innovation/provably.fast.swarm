"""Measure the P-256 account's `__validate__` beside the same account on Starknet's own Stark-curve
ECDSA (`core::ecdsa::check_ecdsa_signature`), the way the evaluator scores (cairo_tests.render's
paired tests, one tree, one toolchain), and write research/p256/benchmark.json. Data for the
season's planning, not public copy.

    python3 research/p256/scripts/benchmark.py --work DIR [--offline]

scarb, snforge and universal-sierra-compiler at campaign.json's versions must be on PATH.
"""
from __future__ import annotations

import argparse
import json
import platform
import random
import subprocess
import sys
from pathlib import Path

SEASON = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SEASON / "evaluator"))

from p256_eval import cairo_tests, workspace  # noqa: E402
from p256_eval.cairo_tests import Case  # noqa: E402
from p256_eval.hidden import make  # noqa: E402
from p256_eval.signer import P256Signer  # noqa: E402

OUT = SEASON / "benchmark.json"
KEYS, SIGNATURES = 8, 16  # the held-out set's shape
BOUNDARY = ("__validate__ called through the account's dispatcher in a Starknet Foundry test, on an account "
            "deployed with its key and with the transaction's hash and signature cheated in: the call_contract "
            "syscall, the entry point reading its calldata (an empty Array<Call>), get_tx_info, reading the "
            "stored key (4 storage reads for P-256, 1 for the Stark curve), the account's decoding, the "
            "verification and the return. The gas is that test's Sierra gas minus the same test's without "
            "the call; hashing the transaction is outside it.")

# The Stark curve (y^2 = x^3 + x + beta over the felt prime), from the corelib's core::ec::stark_curve.
STARK_P = 2**251 + 17 * 2**192 + 1
STARK_N = 0x800000000000010FFFFFFFFFFFFFFFFB781126DCAE7B2321E66A241ADC64D2F
STARK_G = (0x1EF15C18599971B7BECED415A40F0C7DEACFD9B0D1819E03D723D8BC943CFCA,
           0x5668060AA49730B7BE4801DF46EC62DE53ECD11ABE43A32873000C36E8DC1F)


def _stark_add(one, two):
    if one is None:
        return two
    if two is None:
        return one
    (x1, y1), (x2, y2) = one, two
    if x1 == x2 and (y1 + y2) % STARK_P == 0:
        return None
    if one == two:
        slope = (3 * x1 * x1 + 1) * pow(2 * y1, -1, STARK_P) % STARK_P
    else:
        slope = (y2 - y1) * pow(x2 - x1, -1, STARK_P) % STARK_P
    x3 = (slope * slope - x1 - x2) % STARK_P
    return x3, (slope * (x1 - x3) - y1) % STARK_P


def _stark_mul(k, point):
    out = None
    for bit in bin(k)[2:]:
        out = _stark_add(out, out)
        if bit == "1":
            out = _stark_add(out, point)
    return out


def stark_signed(rng: random.Random, keys: int, signatures: int) -> list[Case]:
    """Stark-curve keys (the point's x) and signatures [r, s] on random felts: r = x(k G) and
    s = k^-1 (e + r d) mod n, which check_ecdsa_signature accepts as s R = e G + r Q."""
    secrets = [rng.randrange(1, STARK_N) for _ in range(keys)]
    out = []
    for index in range(signatures):
        d, e = secrets[index % keys], rng.randrange(STARK_P)
        while True:
            k = rng.randrange(1, STARK_N)
            r = _stark_mul(k, STARK_G)[0]
            s = pow(k, -1, STARK_N) * (e + r * d) % STARK_N
            if 0 < r < STARK_N and s:
                break
        out.append(Case(f"stark{index:02d}", e, (_stark_mul(d, STARK_G)[0],), (r, s), None))
    return out


def p256_signed(keys: int, signatures: int) -> list[Case]:
    data = make(P256Signer(), keys, signatures)
    return [Case(f"p256_{index:02d}", int(c["message"], 16), tuple(int(v, 16) for v in c["public_key"]),
                 tuple(int(v, 16) for v in c["signature"]), None) for index, c in enumerate(data["cases"])]


def measure(tree: Path, cases: list[Case], contract: str, offline: bool) -> list[int]:
    workspace.add_tests(tree, cairo_tests.render(cases, [], contract=contract))
    outcome = workspace.run_tests(tree, 1800, offline)
    gas = []
    for case in cases:
        score, base = outcome.tests.get(f"score_{case.name}"), outcome.tests.get(f"base_{case.name}")
        if not score or not base or not score.passed or not base.passed or score.gas is None or base.gas is None:
            raise SystemExit(f"{contract}: {case.name} did not run\n{outcome.output[-3000:]}")
        gas.append(score.gas - base.gas)
    return gas


def version(command: str) -> str:
    return subprocess.run([command, "--version"], capture_output=True, text=True, check=True).stdout.split("\n")[0]


def summary(account: str, verifier: str, gas: list[int], keys: int) -> dict:
    return {"account": account, "verifier": verifier, "signatures": len(gas), "keys": keys,
            "mean_validate_sierra_gas": sum(gas) // len(gas), "min_validate_sierra_gas": min(gas),
            "max_validate_sierra_gas": max(gas)}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--offline", action="store_true")
    args = parser.parse_args(argv)
    campaign = json.loads((SEASON / "campaign.json").read_text())
    tree = workspace.prepare(SEASON / "baseline", args.work)
    p256 = measure(tree, p256_signed(KEYS, SIGNATURES), "P256Account", args.offline)
    stark = measure(tree, stark_signed(random.SystemRandom(), KEYS, SIGNATURES), "StarkAccount", args.offline)
    result = {
        "schema": "provably.fast/p256-benchmark/1",
        "note": "Data for the season's planning, not public copy.",
        "baseline_commit": campaign["baseline"]["commit"],
        "toolchain": {"scarb": version("scarb"), "snforge": version("snforge"),
                      "universal_sierra_compiler": version("universal-sierra-compiler")},
        # Sierra gas does not depend on the machine; the evaluator image runs the x86_64 Linux builds.
        "host": f"{platform.system()} {platform.machine()}",
        "command": "python3 research/p256/scripts/benchmark.py --work DIR --offline",
        "meter": campaign["meter"],
        "boundary": BOUNDARY,
        "p256": summary("p256_accounts::p256::P256Account",
                        "p256_verify::verify::verify over Starknet's secp256r1 syscalls", p256, KEYS),
        "stark": summary("p256_accounts::stark::StarkAccount", "core::ecdsa::check_ecdsa_signature", stark, KEYS),
    }
    result["p256_over_stark"] = round(result["p256"]["mean_validate_sierra_gas"]
                                      / result["stark"]["mean_validate_sierra_gas"], 1)
    OUT.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({k: result[k] for k in ("p256", "stark", "p256_over_stark")}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())

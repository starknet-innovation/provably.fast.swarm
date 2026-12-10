"""Score one patch: apply it, judge every check case, set up an account for each held-out key and
measure its transactions' validation, build the account with mainnet's libfuncs, and write one
result.

    python -m mldsa87_eval.score --baseline DIR --patch FILE --hidden FILE --work DIR --out FILE \\
        [--corpus FILE] [--offline]

Verdicts: ACCEPTED (every check passed; the score is the mean Sierra gas of one transaction's
`__validate__` over the held-out set), REJECTED (the candidate failed a declared check; reason_code
says which) or INFRASTRUCTURE_FAILED (the evaluator itself failed). An accepted score above
Starknet's 100M validation gas cap is still a score: `fits_validation_cap` says whether its dearest
held-out transaction fits. `setup_l2_gas` is what setting an account up costs: its deployment and
every setup transaction, in the L2 gas Starknet charges (storage included).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import random
import sys
import time
from pathlib import Path

from . import cairo_tests, cases, policy, workspace
from .cairo_tests import Case
from .signer import MlDsaSigner

SCHEMA = "provably.fast/mldsa87-score/1"
PACKAGE_DIR = Path(__file__).resolve().parent
BOUNDARY = PACKAGE_DIR.parent / "tests" / "data" / "boundary.json"
VALIDATION_GAS_CAP = 100_000_000


def scorer_digest() -> str:
    """The evaluator's own identity: a digest of its source files."""
    digest = hashlib.sha256()
    for path in sorted(PACKAGE_DIR.glob("*.py")):
        digest.update(path.name.encode() + b"\0" + path.read_bytes() + b"\0")
    return digest.hexdigest()


def set_digest(items: list[Case]) -> str:
    canonical = json.dumps([[c.message, list(c.public_key), list(c.signature)] for c in items],
                           separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()


def no_results(outcome: workspace.Run) -> tuple[str, str]:
    """The verdict when snforge gave no results. The compiler refusing the candidate's code, and its
    build or tests outgrowing the sandbox's memory, are the candidate's; anything else is ours."""
    if "could not compile" in outcome.output:
        return "REJECTED", "BUILD_FAILED"
    if workspace.killed(outcome):
        return "REJECTED", "OUT_OF_MEMORY"
    return "INFRASTRUCTURE_FAILED", "SNFORGE_NO_RESULTS"


def run(baseline: Path, patch: bytes, hidden: list[Case], checks: list[Case], work: Path,
        offline: bool, timeout_s: int = 2700) -> dict:
    started = time.time()
    result: dict = {"schema": SCHEMA, "patch_sha256": hashlib.sha256(patch).hexdigest(),
                    "scorer_sha256": scorer_digest(), "hidden_set_sha256": set_digest(hidden),
                    "checks": len(checks), "held_out": len(hidden)}

    def finish(verdict: str, reason: str, **extra) -> dict:
        result.update(verdict=verdict, reason_code=reason, duration_s=round(time.time() - started, 1),
                      **extra)
        return result

    tree = workspace.prepare(baseline, work)
    surface = policy.check(patch, tree)
    if not surface.ok:
        return finish("REJECTED", surface.reason, paths=list(surface.paths))
    if not policy.apply(patch, tree):
        return finish("REJECTED", "PATCH_DOES_NOT_APPLY")
    conditional = policy.conditional(tree, surface.paths)
    if conditional:
        return finish("REJECTED", "PATCH_CONDITIONAL_COMPILATION", paths=list(conditional))
    result["paths"] = list(surface.paths)
    workspace.add_tests(tree, cairo_tests.render(hidden, checks))
    outcome = workspace.run_tests(tree, timeout_s, offline)
    if outcome.timed_out:
        return finish("REJECTED", "TIMEOUT")
    if not outcome.tests:
        verdict, reason = no_results(outcome)
        return finish(verdict, reason, log_tail=outcome.output[-3000:])
    keys = cairo_tests.setup_keys(hidden, checks)
    checked = {f"{'ok' if c.expect else 'no'}_{c.name}" for c in checks}
    setups = {f"setup_{k}" for k in keys} | {f"none_{k}" for k in keys}
    measured = {f"score_{c.name}" for c in hidden} | {f"base_{c.name}" for c in hidden}
    missing = sorted((checked | setups | measured) - set(outcome.tests))
    if missing:
        if workspace.killed(outcome):
            return finish("REJECTED", "OUT_OF_MEMORY", missing=missing[:20])
        return finish("INFRASTRUCTURE_FAILED", "TESTS_MISSING", missing=missing[:20])
    failed = {name for name in checked | setups | measured if not outcome.tests[name].passed}
    if failed & checked:
        return finish("REJECTED", "CHECK_FAILED", failed=sorted(failed & checked))
    if failed & setups:
        # Which key stays private with the held-out set; the limit is the one reason that is not.
        over = "setup transaction over the limit" in outcome.output
        return finish("REJECTED", "SETUP_OVER_GAS_LIMIT" if over else "SETUP_FAILED",
                      setup_gas_limit=cairo_tests.SETUP_GAS_LIMIT, failed_count=len(failed & setups))
    if failed:
        # A held-out transaction was refused; which one stays private with the held-out set.
        return finish("REJECTED", "HELD_OUT_SIGNATURE_REJECTED", failed_count=len(failed))
    gas: list[int] = []
    for case in hidden:
        score, base = outcome.tests[f"score_{case.name}"].gas, outcome.tests[f"base_{case.name}"].gas
        if score is None or base is None:
            return finish("INFRASTRUCTURE_FAILED", "GAS_MISSING")
        gas.append(score - base)
    setup: list[int] = []
    for key in keys:
        done, none = outcome.tests[f"setup_{key}"].l2_gas, outcome.tests[f"none_{key}"].l2_gas
        if done is None or none is None:
            return finish("INFRASTRUCTURE_FAILED", "GAS_MISSING")
        setup.append(done - none)
    worst = max(gas)
    ok, reason, facts = workspace.declarable(tree, timeout_s, offline)
    if not ok:
        return finish("REJECTED", reason, declare=facts)
    return finish("ACCEPTED", "SCORED", score_l2_gas=sum(gas) // len(gas), worst_l2_gas=worst,
                  best_l2_gas=min(gas), fits_validation_cap=worst <= VALIDATION_GAS_CAP,
                  setup_l2_gas=sum(setup) // len(setup), declare=facts)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--baseline", type=Path, required=True)
    parser.add_argument("--patch", type=Path, required=True)
    parser.add_argument("--hidden", type=Path, required=True)
    parser.add_argument("--corpus", type=Path)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--fresh-keys", type=int, default=2)
    parser.add_argument("--timeout", type=int, default=2700)
    args = parser.parse_args(argv)
    try:
        checks = cases.load(BOUNDARY, "edge") + cases.zero_key("zero_t1") + cases.fresh(MlDsaSigner(), args.fresh_keys, random.Random())
        if args.corpus and args.corpus.exists():
            checks += cases.load(args.corpus, "corpus")
        hidden = cases.load(args.hidden, "held", expect_valid=True)
        hidden = [Case(c.name, c.message, c.public_key, c.signature, None) for c in hidden]
        result = run(args.baseline, args.patch.read_bytes(), hidden, checks, args.work, args.offline,
                     args.timeout)
    except Exception as error:  # the evaluator's own failure, never the candidate's
        result = {"schema": SCHEMA, "verdict": "INFRASTRUCTURE_FAILED",
                  "reason_code": "EVALUATOR_ERROR", "error": f"{type(error).__name__}: {error}"[:500]}
    args.out.write_text(json.dumps(result, indent=1, sort_keys=True) + "\n")
    print(json.dumps({k: result.get(k) for k in ("verdict", "reason_code", "score_l2_gas")}))
    return 0 if result.get("verdict") != "INFRASTRUCTURE_FAILED" else 2


if __name__ == "__main__":
    sys.exit(main())

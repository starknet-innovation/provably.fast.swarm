"""Score one patch: apply it, judge every check case, deploy an account for each held-out key and
measure its transactions' validation, build the account with mainnet's libfuncs, and write one
result.

    python -m p256_eval.score --baseline DIR --patch FILE --hidden FILE --work DIR --out FILE \\
        [--corpus FILE] [--offline]

Verdicts: ACCEPTED (every check passed; the score is the mean Sierra gas of one transaction's
`__validate__` over the held-out set), REJECTED (the candidate failed a declared check; reason_code
says which) or INFRASTRUCTURE_FAILED (the evaluator itself failed). A score above Starknet's 100M
validation gas cap still counts: `fits_validation_cap` says whether its dearest held-out transaction
fits.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import random
import re
import sys
import time
from pathlib import Path

from . import cairo_tests, cases, policy, workspace
from .cairo_tests import Case
from .signer import P256Signer

SCHEMA = "provably.fast/p256-score/1"
PACKAGE_DIR = Path(__file__).resolve().parent
FIXTURE = PACKAGE_DIR.parent / "tests" / "data" / "p256_fixture.json"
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


_ANY_HEX = re.compile(r"0x[0-9a-fA-F]+")
_EVAL_REF = re.compile(r"eval\.cairo|\b(?:score|base|sig)_held\w*\b|\b(?:setup|none)_pk_\d+\b", re.IGNORECASE)
_SNIPPET_LINE = re.compile(r"^\s*(?:\d+\s*\||\||-->|\^+|~+|= (?:note|help):)")


def sanitize_log_tail(output: str, eval_source: str = "", limit: int = 3000) -> str:
    """Strip lines referencing eval.cairo (and their diagnostic snippets) and redact hex literals
    that could expose held-out inputs."""
    _ = eval_source
    kept: list[str] = []
    skip_snippet = False
    for line in output.splitlines():
        if _EVAL_REF.search(line):
            kept.append("[redacted: eval.cairo]")
            skip_snippet = True
            continue
        if skip_snippet:
            if not line.strip() or _SNIPPET_LINE.match(line):
                continue
            skip_snippet = False
        kept.append(_ANY_HEX.sub("0x<redacted>", line))
    return "\n".join(kept)[-limit:]


def no_results(outcome: workspace.Run) -> tuple[str, str]:
    """The verdict when snforge gave no results. The compiler refusing the candidate's code, and its
    build or tests outgrowing the sandbox's memory, are the candidate's; anything else is ours."""
    if "could not compile" in outcome.output:
        return "REJECTED", "BUILD_FAILED"
    if workspace.killed(outcome):
        return "REJECTED", "OUT_OF_MEMORY"
    return "INFRASTRUCTURE_FAILED", "SNFORGE_NO_RESULTS"


def run(baseline: Path, patch: bytes, hidden: list[Case], checks: list[Case], work: Path,
        offline: bool, timeout_s: int = 1800) -> dict:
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
    forbidden = policy.forbidden_syscalls(tree, surface.paths)
    if forbidden:
        return finish("REJECTED", "PATCH_FORBIDDEN_SYSCALL", paths=list(forbidden))
    result["paths"] = list(surface.paths)
    tests_source = cairo_tests.render(hidden, checks)
    workspace.add_tests(tree, tests_source)
    outcome = workspace.run_tests(tree, timeout_s, offline)
    if outcome.timed_out:
        return finish("REJECTED", "TIMEOUT")
    if outcome.duplicate_tests:
        return finish("REJECTED", "SNFORGE_OUTPUT_INVALID")
    if not outcome.tests:
        verdict, reason = no_results(outcome)
        return finish(verdict, reason, log_tail=sanitize_log_tail(outcome.output, tests_source))
    expected = {f"{'ok' if c.expect else 'no'}_{c.name}" for c in checks}
    expected |= {f"score_{c.name}" for c in hidden} | {f"base_{c.name}" for c in hidden}
    missing = sorted(expected - set(outcome.tests))
    if missing:
        if workspace.killed(outcome):
            return finish("REJECTED", "OUT_OF_MEMORY", missing=missing[:20])
        return finish("INFRASTRUCTURE_FAILED", "TESTS_MISSING", missing=missing[:20])
    unexpected = sorted(set(outcome.tests) - expected)
    if unexpected:
        return finish("REJECTED", "SNFORGE_OUTPUT_INVALID", unexpected=unexpected[:20])
    failed = sorted(name for name in expected if not outcome.tests[name].passed)
    failed_checks = [n for n in failed if not n.startswith(("score_", "base_"))]
    if failed_checks:
        return finish("REJECTED", "CHECK_FAILED", failed=failed_checks)
    if failed:
        # A held-out transaction was refused; which one stays private with the held-out set.
        return finish("REJECTED", "HELD_OUT_SIGNATURE_REJECTED", failed_count=len(failed))
    if outcome.returncode != 0:
        return finish("INFRASTRUCTURE_FAILED", "SNFORGE_NONZERO_EXIT")
    gas: list[int] = []
    for case in hidden:
        measured, base = outcome.tests[f"score_{case.name}"].gas, outcome.tests[f"base_{case.name}"].gas
        if measured is None or base is None:
            return finish("INFRASTRUCTURE_FAILED", "GAS_MISSING")
        if base < 0 or measured <= base:
            return finish("INFRASTRUCTURE_FAILED", "GAS_INVALID")
        gas.append(measured - base)
    worst = max(gas)
    ok, reason, facts = workspace.declarable(tree, timeout_s, offline)
    if not ok:
        return finish("REJECTED", reason, declare=facts)
    return finish("ACCEPTED", "SCORED", score_l2_gas=sum(gas) // len(gas), worst_l2_gas=worst,
                  fits_validation_cap=worst <= VALIDATION_GAS_CAP, declare=facts)


def checks_for(signer: P256Signer, fresh_keys: int, rng: random.Random, corpus: Path | None) -> list[Case]:
    """Every check a patch must pass: the fixture, fresh signatures and their tamperings, the
    relation's edges, Wycheproof's vectors and every past break."""
    out = cases.season_fixture(FIXTURE) + cases.fresh(signer, fresh_keys, rng) + cases.edges(signer, rng)
    out += cases.wycheproof_cases()
    if corpus and corpus.exists():
        out += cases.load(corpus, "corpus")
    return out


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
    parser.add_argument("--timeout", type=int, default=1800)
    args = parser.parse_args(argv)
    try:
        checks = checks_for(P256Signer(), args.fresh_keys, random.Random(), args.corpus)
        hidden = [Case(c.name, c.message, c.public_key, c.signature, None)
                  for c in cases.load(args.hidden, "held", expect_valid=True)]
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

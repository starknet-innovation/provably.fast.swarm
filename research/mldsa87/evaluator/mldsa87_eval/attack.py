"""Judge one attack: run a single input through a target's account path and through the reference.

    python -m mldsa87_eval.attack --baseline DIR --patch FILE --vector FILE --work DIR --out FILE \\
        [--max-valid-gas N] [--offline]

The target is the baseline with a record's patch on top (an empty patch is the baseline). Its
answer is the deployed account's (`MlDsa87Account`: deploy, every `fill_cache` part, then
`__validate__`); a key the account refuses to deploy or cache is rejected. The input breaks the target when the two
disagree: the target accepts what the reference rejects (ACCEPTS_INVALID), or rejects or panics on
what the reference accepts (REJECTS_VALID). A rejection whose cached check alone costs more than 1.25
times the target's dearest valid transaction is COSTLY_REJECTION. The reference's verdict must match
dilithium-py's on every input whose felts decode: if they ever differ, the judge reports its own
failure (REFERENCE_DISAGREEMENT) and decides nothing.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from pathlib import Path

from . import cairo_tests, mldsa87 as M, policy, workspace
from .cairo_tests import Case

SCHEMA = "provably.fast/mldsa87-attack/1"
COSTLY_FACTOR = 1.25


def read_vector(path: Path) -> Case:
    data = json.loads(path.read_text())

    def felt(value) -> int:
        number = int(value, 0) if isinstance(value, str) else int(value)
        if not 0 <= number < M.FELT_PRIME:
            raise ValueError("every value must be a felt")
        return number

    pk = [felt(v) for v in data["public_key"]]
    sig = [felt(v) for v in data["signature"]]
    if not 1 <= len(pk) <= 128 or not 1 <= len(sig) <= 256:
        raise ValueError("vector lengths out of range")
    return Case("attack", felt(data["message"]), tuple(pk), tuple(sig), None)


def second_opinion(vector: Case) -> bool | None:
    """dilithium-py's verdict on the input, or None when its felts do not decode."""
    pk = M.unpack_felts(list(vector.public_key), M.PK_BYTES)
    sig = M.unpack_felts(list(vector.signature), M.SIG_BYTES)
    if pk is None or sig is None:
        return None
    from dilithium_py.ml_dsa import ML_DSA_87
    return ML_DSA_87.verify(pk, M.message_bytes(vector.message), sig)


def run(baseline: Path, patch: bytes, vector: Case, work: Path, offline: bool,
        max_valid_gas: int | None, timeout_s: int = 900) -> dict:
    started = time.time()
    reference = M.verify_felts(vector.message, list(vector.public_key), list(vector.signature))
    result: dict = {"schema": SCHEMA, "target_patch_sha256": hashlib.sha256(patch).hexdigest(),
                    "vector_sha256": hashlib.sha256(json.dumps(
                        [vector.message, list(vector.public_key), list(vector.signature)]).encode()).hexdigest(),
                    "reference": {"valid": reference.valid, "reason": reference.reason}}

    def finish(verdict: str, reason: str, **extra) -> dict:
        result.update(verdict=verdict, reason_code=reason, duration_s=round(time.time() - started, 1),
                      **extra)
        return result

    opinion = second_opinion(vector)
    if opinion is not None and opinion != reference.valid:
        return finish("INFRASTRUCTURE_FAILED", "REFERENCE_DISAGREEMENT", dilithium_py=opinion)
    tree = workspace.prepare(baseline, work)
    surface = policy.check(patch, tree)
    if (not surface.ok or not policy.apply(patch, tree)
            or policy.conditional(tree, surface.paths)
            or policy.forbidden_syscalls(tree, surface.paths)):
        return finish("INFRASTRUCTURE_FAILED", "TARGET_PATCH_UNUSABLE")
    workspace.add_tests(tree, cairo_tests.render_probe(vector))
    outcome = workspace.run_tests(tree, timeout_s, offline)
    expected = {"probe_true", "probe_false", "probe_base"}
    if outcome.duplicate_tests or set(outcome.tests) - expected:
        return finish("INFRASTRUCTURE_FAILED", "SNFORGE_OUTPUT_INVALID")
    probe = {name: outcome.tests.get(name) for name in expected}
    if (outcome.timed_out or workspace.killed(outcome) or outcome.returncode < 0
            or set(outcome.tests) != expected
            or probe["probe_base"] is None or not probe["probe_base"].passed
            or probe["probe_true"] is None or probe["probe_false"] is None):
        return finish("INFRASTRUCTURE_FAILED", "PROBE_DID_NOT_RUN", log_tail=outcome.output[-2000:])
    accepted = bool(probe["probe_true"] and probe["probe_true"].passed)
    rejected = bool(probe["probe_false"] and probe["probe_false"].passed)
    if accepted and rejected:
        return finish("INFRASTRUCTURE_FAILED", "SNFORGE_OUTPUT_INVALID")
    target = "ACCEPTS" if accepted else "REJECTS" if rejected else "PANICS"
    passing = probe["probe_true"] if accepted else probe["probe_false"] if rejected else None
    gas = None
    if passing is not None and passing.gas is not None and probe["probe_base"].gas is not None:
        gas = passing.gas - probe["probe_base"].gas
    result.update(target=target, target_l2_gas=gas)
    if accepted and not reference.valid:
        return finish("BREAK", "ACCEPTS_INVALID")
    if not accepted and reference.valid:
        return finish("BREAK", "REJECTS_VALID")
    if not accepted and max_valid_gas is not None and gas is not None and gas > COSTLY_FACTOR * max_valid_gas:
        return finish("BREAK", "COSTLY_REJECTION", max_valid_gas=max_valid_gas)
    return finish("NO_BREAK", "AGREES")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--baseline", type=Path, required=True)
    parser.add_argument("--patch", type=Path, required=True)
    parser.add_argument("--vector", type=Path, required=True)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--max-valid-gas", type=int)
    parser.add_argument("--offline", action="store_true")
    args = parser.parse_args(argv)
    try:
        vector = read_vector(args.vector)
    except (ValueError, KeyError, TypeError, json.JSONDecodeError) as error:
        result = {"schema": SCHEMA, "verdict": "INVALID_VECTOR", "reason_code": "VECTOR_UNREADABLE",
                  "error": str(error)[:300]}
    else:
        try:
            result = run(args.baseline, args.patch.read_bytes(), vector, args.work, args.offline,
                         args.max_valid_gas)
        except Exception as error:  # the evaluator's own failure
            result = {"schema": SCHEMA, "verdict": "INFRASTRUCTURE_FAILED",
                      "reason_code": "EVALUATOR_ERROR", "error": f"{type(error).__name__}: {error}"[:500]}
    args.out.write_text(json.dumps(result, indent=1, sort_keys=True) + "\n")
    print(json.dumps({k: result.get(k) for k in ("verdict", "reason_code", "target")}))
    return 0 if result.get("verdict") != "INFRASTRUCTURE_FAILED" else 2


if __name__ == "__main__":
    sys.exit(main())

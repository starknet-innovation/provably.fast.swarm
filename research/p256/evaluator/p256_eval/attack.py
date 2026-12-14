"""Judge one attack: run a single input through a target's account check and through the reference.

    python -m p256_eval.attack --baseline DIR --patch FILE --vector FILE --work DIR --out FILE \\
        [--max-valid-gas N] [--offline]

The target is the baseline with a record's patch on top (an empty patch is the baseline). Its
answer is the deployed account's own `__validate__` check (`P256Account::__validate__`: the
account's decoding, then the candidate's `p256_verify::verify::verify`). The input breaks the
target when the two disagree: the target accepts what the reference rejects (ACCEPTS_INVALID), or
rejects or panics on what the reference accepts (REJECTS_VALID). A rejection costs about what
verifying the same input would, and an input can ask for more work than any honest signature: the
scalars u1 and u2 it makes can have up to 510 bits set between them, against about 256, and a
double-and-add pays a point addition for each. So the judge learns what the target pays per bit
from fresh valid signatures, and a rejection is COSTLY_REJECTION when it costs more than 1.25 times
the dearer of the target's worst valid transaction and what the target would pay to verify that
much work.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from pathlib import Path

from . import cairo_tests, p256 as P, policy, workspace
from .cairo_tests import Case
from .signer import P256Signer

SCHEMA = "provably.fast/p256-attack/1"
COSTLY_FACTOR = 1.25
WORK_SIGNATURES = 16    # fresh signatures to pick the least and the most work from
WORK_SPREAD = 24        # bits the two must differ by, or sixteen more are signed once
MAX_VECTOR_FELTS = 16


def work_points(signer: P256Signer | None = None) -> list[Case]:
    """Two fresh valid signatures, the one with the fewest bits set in u1 and u2 named work_lo and
    the one with the most work_hi, far enough apart to fit the target's cost per bit."""
    signer = signer or P256Signer()
    key = signer.keygen()
    signed: list[tuple[int, object]] = []
    for round_ in range(2):
        for index in range(WORK_SIGNATURES):
            made = signer.sign(key, 2 + round_ * WORK_SIGNATURES + index)
            signed.append((P.verify_work(made.message, made.public_key, made.signature), made))
        low, high = min(signed, key=lambda w: w[0]), max(signed, key=lambda w: w[0])
        if high[0] - low[0] >= WORK_SPREAD:
            break
    return [Case("work_lo", low[1].message, tuple(low[1].public_key), tuple(low[1].signature), True),
            Case("work_hi", high[1].message, tuple(high[1].public_key), tuple(high[1].signature), True)]


def allowed_gas(max_valid_gas: int, work: int | None, points: list[tuple[int, int]]) -> tuple[int, float | None]:
    """The gas a rejection of an input needing `work` bits may cost before the factor: the target's
    worst valid transaction, or more when the input asks for more work than the dearer fitted point,
    at the target's own cost per bit. `points` pairs work with measured gas."""
    if work is None or len(points) < 2:
        return max_valid_gas, None
    (w_lo, g_lo), (w_hi, g_hi) = sorted(points)[0], sorted(points)[-1]
    if w_hi <= w_lo or g_hi <= g_lo:
        return max_valid_gas, None
    per_step = (g_hi - g_lo) / (w_hi - w_lo)
    if work <= w_hi:
        return max_valid_gas, per_step
    return max(max_valid_gas, int(g_hi + per_step * (work - w_hi))), per_step


def read_vector(path: Path) -> Case:
    data = json.loads(path.read_text())

    def felt(value) -> int:
        number = int(value, 0) if isinstance(value, str) else int(value)
        if not 0 <= number < P.FELT_PRIME:
            raise ValueError("every value must be a felt")
        return number

    pk = [felt(v) for v in data["public_key"]]
    sig = [felt(v) for v in data["signature"]]
    if not 1 <= len(pk) <= MAX_VECTOR_FELTS or not 1 <= len(sig) <= MAX_VECTOR_FELTS:
        raise ValueError("vector lengths out of range")
    return Case("attack", felt(data["message"]), tuple(pk), tuple(sig), None)


def run(baseline: Path, patch: bytes, vector: Case, work: Path, offline: bool,
        max_valid_gas: int | None, timeout_s: int = 900, points: list[Case] | None = None) -> dict:
    started = time.time()
    reference = P.verify_felts(vector.message, list(vector.public_key), list(vector.signature))
    steps = P.verify_work(vector.message, list(vector.public_key), list(vector.signature))
    result: dict = {"schema": SCHEMA, "target_patch_sha256": hashlib.sha256(patch).hexdigest(),
                    "vector_sha256": hashlib.sha256(json.dumps(
                        [vector.message, list(vector.public_key), list(vector.signature)]).encode()).hexdigest(),
                    "reference": {"valid": reference.valid, "reason": reference.reason}, "work_steps": steps}
    if points is None:
        points = work_points() if max_valid_gas is not None else []

    def finish(verdict: str, reason: str, **extra) -> dict:
        result.update(verdict=verdict, reason_code=reason, duration_s=round(time.time() - started, 1),
                      **extra)
        return result

    tree = workspace.prepare(baseline, work)
    surface = policy.check(patch, tree)
    if (not surface.ok or not policy.apply(patch, tree)
            or policy.conditional(tree, surface.paths)
            or policy.forbidden_syscalls(tree, surface.paths)):
        return finish("INFRASTRUCTURE_FAILED", "TARGET_PATCH_UNUSABLE")
    workspace.add_tests(tree, cairo_tests.render_probe(vector, points))
    outcome = workspace.run_tests(tree, timeout_s, offline)
    expected = {"probe_true", "probe_false", "probe_base"}
    expected |= {f"score_{p.name}" for p in points} | {f"base_{p.name}" for p in points}
    if outcome.duplicate_tests or set(outcome.tests) - expected:
        return finish("INFRASTRUCTURE_FAILED", "SNFORGE_OUTPUT_INVALID")
    probe = {name: outcome.tests.get(name) for name in ("probe_true", "probe_false", "probe_base")}
    if (outcome.timed_out or workspace.killed(outcome) or outcome.returncode < 0
            or set(outcome.tests) != expected
            or probe["probe_base"] is None or not probe["probe_base"].passed
            or probe["probe_true"] is None or probe["probe_false"] is None):
        return finish("INFRASTRUCTURE_FAILED", "PROBE_DID_NOT_RUN", log_tail=outcome.output[-2000:])
    fitted: list[tuple[int, int]] = []
    for point in points:
        measured, base = outcome.tests.get(f"score_{point.name}"), outcome.tests.get(f"base_{point.name}")
        if measured is None or not measured.passed or measured.gas is None or base is None or base.gas is None:
            # The target rejects a fresh valid signature: the probe decides, the fit is dropped.
            fitted = []
            break
        fitted.append((P.verify_work(point.message, list(point.public_key), list(point.signature)) or 0,
                       measured.gas - base.gas))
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
    if not accepted and max_valid_gas is not None and gas is not None:
        allowed, per_step = allowed_gas(max_valid_gas, steps, fitted)
        result.update(allowed_gas=allowed, gas_per_step=None if per_step is None else round(per_step),
                      work_points=[{"steps": w, "l2_gas": g} for w, g in fitted])
        if gas > COSTLY_FACTOR * allowed:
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

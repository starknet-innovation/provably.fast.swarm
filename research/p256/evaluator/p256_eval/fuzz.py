"""Hammer one patch: many inputs at once, each judged by the patch and by the reference.

    python -m p256_eval.fuzz < job.json

The job is {"patch_base64": ..., "seed": int, "keys": int, "mutations": int, "max_valid_gas": int
| null}, read from standard input as the evaluator image reads its jobs. The inputs are the
evaluator's own checks on fresh keys (valid signatures, a tampering of each part, malformed
encodings, the relation's edges) plus random mutations of valid ones: a felt set to an edge value
or flipped by one bit, r or s set to a value at the edge of its range (s to n - s stays valid), the
key moved to a point the account must refuse or to another point, a changed length or message, two
felts swapped. snforge screens them in batches. Each input the patch answers unlike the reference,
and each rejection over 1.25 times the patch's worst valid gas, is judged again by p256_eval.attack
exactly as an attack job is (which also weighs the input's work), so a reported break is one the
evaluator would grant. The result, the last line of standard output, lists those breaks with their
vectors, ready for `pvfast remote p256 file`.
"""
from __future__ import annotations

import base64
import json
import random
import sys
import tempfile
import time
from pathlib import Path

from . import attack, cases, p256 as P, policy, workspace
from .cairo_tests import CHECK, Case
from .signer import P256Signer, Signed

SCHEMA = "provably.fast/p256-fuzz/1"
BASELINE = Path("/opt/p256/baseline")
TOP = (1 << 256) - 1
EDGES = (0, 1, P.WORD - 1, P.WORD, P.N % P.WORD, P.N // P.WORD, P.P % P.WORD, P.P // P.WORD, P.FELT_PRIME - 1)
SCALARS = (0, 1, P.N - 1, P.N, P.N + 1, P.P, TOP)
LABELS = ("sig_edge", "key_edge", "sig_bit", "key_bit", "message_bit", "r_value", "s_value", "key_point",
          "length", "swap")
CONFIRM = 8  # each confirmation is a build of its own
BATCH = 150  # inputs per snforge run


def _key_point(rng: random.Random, x: int, y: int) -> tuple[int, int]:
    """A point the account must refuse, or another point of the curve."""
    return rng.choice([(0, 0), (x, (y + 1) % P.P), (x, P.P - y), P.G, P.neg(P.G),
                       (x + P.P, y) if x + P.P <= TOP else (P.P, y), (x, y + P.P) if y + P.P <= TOP else (x, P.P)])


def mutation(rng: random.Random, signed: Signed, name: str) -> Case:
    """One random change to a valid input; its expected verdict is the reference's."""
    m, pk, sig = signed.message, list(signed.public_key), list(signed.signature)
    (x, y), (r, s) = P.unpack(pk), P.unpack(sig)
    kind = rng.randrange(len(LABELS))
    if kind == 0:
        sig[rng.randrange(len(sig))] = rng.choice(EDGES)
    elif kind == 1:
        pk[rng.randrange(len(pk))] = rng.choice(EDGES)
    elif kind in (2, 3):
        felts = sig if kind == 2 else pk
        index = rng.randrange(len(felts))
        felts[index] = (felts[index] ^ (1 << rng.randrange(251))) % P.FELT_PRIME
    elif kind == 4:
        m = (m ^ (1 << rng.randrange(251))) % P.FELT_PRIME
    elif kind == 5:
        sig = P.signature_felts(rng.choice(SCALARS + (P.N - r,)), s)
    elif kind == 6:
        sig = P.signature_felts(r, rng.choice(SCALARS + (P.N - s,)))
    elif kind == 7:
        pk = P.key_felts(*_key_point(rng, x, y))
    elif kind == 8:
        felts = sig if rng.random() < 0.5 else pk
        if rng.random() < 0.5:
            del felts[rng.randrange(len(felts))]
        else:
            felts.insert(rng.randrange(len(felts) + 1), rng.choice(EDGES))
    else:
        felts = sig if rng.random() < 0.5 else pk
        index = rng.randrange(len(felts) - 1)
        felts[index], felts[index + 1] = felts[index + 1], felts[index]
    return Case(f"{name}_{LABELS[kind]}", m, tuple(pk), tuple(sig), P.verify_felts(m, pk, sig).valid)


def inputs(signer: P256Signer, rng: random.Random, keys: int, mutations: int) -> list[Case]:
    """The evaluator's checks on fresh keys, then mutations of four valid signatures."""
    out = cases.fresh(signer, keys, rng) + cases.edges(signer, rng)
    made = [signer.keygen() for _ in range(2)]
    signed = [signer.sign(key, rng.randrange(P.FELT_PRIME)) for key in made for _ in range(2)]
    for index in range(mutations):
        out.append(mutation(rng, signed[index % len(signed)], f"z{index:04d}"))
    return out


def _felts(values: tuple[int, ...]) -> str:
    return ", ".join(hex(v) for v in values)


def render(checks: list[Case]) -> str:
    """ok_<case> for inputs the reference accepts; no_<case> and its gas baseline base_<case> for
    the rest, so a rejection's cost is the difference between the two.

    Screening runs fast at the crate level (`verify_felts`) on patches that have already passed
    `score.py`'s `forbidden_syscalls` and deployed-account checks; every suspect is then confirmed
    authoritatively by `attack.run()` inside the deployed account `__validate__` context."""
    out = [CHECK]
    for case in checks:
        body = [f"    let pk = array![{_felts(case.public_key)}];", f"    let sig = array![{_felts(case.signature)}];"]
        call = f"verify_felts({hex(case.message)}, pk.span(), sig.span())"
        if case.expect:
            out += ["#[test]", f"fn ok_{case.name}() {{", *body, f"    assert!({call});", "}", ""]
            continue
        out += ["#[test]", f"fn no_{case.name}() {{", *body, f"    assert!(!{call});", "}", "",
                "#[test]", f"fn base_{case.name}() {{", *body,
                "    assert!(pk.len() + sig.len() != 0);", "}", ""]
    return "\n".join(out)


def suspects(checks: list[Case], tests: dict, max_valid_gas: int | None) -> list[Case]:
    """Inputs the patch answered unlike the reference, or rejected too expensively."""
    out = []
    for case in checks:
        test = tests.get(f"{'ok' if case.expect else 'no'}_{case.name}")
        if test is None or not test.passed:
            out.append(case)
            continue
        base = tests.get(f"base_{case.name}")
        if (not case.expect and max_valid_gas and test.gas is not None and base is not None and base.gas is not None
                and test.gas - base.gas > attack.COSTLY_FACTOR * max_valid_gas):
            out.append(case)
    return out


def run(patch: bytes, seed: int, keys: int, mutations: int, max_valid_gas: int | None, root: Path,
        baseline: Path = BASELINE) -> dict:
    started = time.time()
    result: dict = {"schema": SCHEMA, "seed": seed}

    def finish(verdict: str, **extra) -> dict:
        result.update(verdict=verdict, duration_s=round(time.time() - started, 1), **extra)
        return result

    checks = inputs(P256Signer(), random.Random(seed), keys, mutations)
    tree = workspace.prepare(baseline, root / "screen")
    surface = policy.check(patch, tree)
    if (not surface.ok or not policy.apply(patch, tree)
            or policy.conditional(tree, surface.paths)
            or policy.forbidden_syscalls(tree, surface.paths)):
        return finish("INFRASTRUCTURE_FAILED", reason_code="TARGET_PATCH_UNUSABLE")
    # One tree for every batch: only the tests change, so the patched verifier builds once.
    found: list[Case] = []
    for start in range(0, len(checks), BATCH):
        batch = checks[start:start + BATCH]
        workspace.add_tests(tree, render(batch))
        outcome = workspace.snforge(tree, 3600, True)
        if outcome.timed_out or outcome.duplicate_tests or not outcome.tests:
            return finish("INFRASTRUCTURE_FAILED", reason_code="SCREEN_DID_NOT_RUN", cases=len(checks),
                          log_tail=outcome.output[-2000:])
        found += suspects(batch, outcome.tests, max_valid_gas)
    breaks = []
    points = attack.work_points() if found and max_valid_gas is not None else []
    for index, case in enumerate(found[:CONFIRM]):
        probe = Case("attack", case.message, case.public_key, case.signature, None)
        judged = attack.run(baseline, patch, probe, root / f"confirm{index}", True, max_valid_gas, points=points)
        if judged.get("verdict") == "INFRASTRUCTURE_FAILED":
            return finish("INFRASTRUCTURE_FAILED", reason_code="CONFIRM_DID_NOT_RUN",
                          confirm_reason=judged.get("reason_code"))
        if judged.get("verdict") == "BREAK":
            breaks.append({"case": case.name, "reason_code": judged["reason_code"], "vector": {
                "message": hex(case.message), "public_key": [hex(v) for v in case.public_key],
                "signature": [hex(v) for v in case.signature]}})
    return finish("BREAKS" if breaks else "NO_BREAK", cases=len(checks), suspects=len(found), breaks=breaks)


def main() -> int:
    try:
        job = json.loads(sys.stdin.buffer.read())
        limit = job.get("max_valid_gas")
        result = run(base64.b64decode(job.get("patch_base64") or "", validate=True), int(job["seed"]),
                     int(job.get("keys", 2)), int(job.get("mutations", 300)),
                     limit if isinstance(limit, int) and limit > 0 else None,
                     Path(tempfile.mkdtemp(prefix="p256-fuzz-")))
    except Exception as error:  # the fuzzer's own failure
        result = {"schema": SCHEMA, "verdict": "INFRASTRUCTURE_FAILED", "reason_code": "FUZZ_ERROR",
                  "error": f"{type(error).__name__}: {error}"[:500]}
    sys.stdout.write("\n" + json.dumps(result, sort_keys=True, separators=(",", ":")) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())

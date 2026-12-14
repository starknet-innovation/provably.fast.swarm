"""Hammer one patch: hundreds of inputs at once, each judged by the patch and by the reference.

    python -m falcon1024_eval.fuzz < job.json

The job is {"patch_base64": ..., "seed": int, "keys": int, "mutations": int, "max_valid_gas": int
| null}, read from standard input as the evaluator image reads its jobs. The inputs are the
evaluator's own checks on fresh keys (valid signatures, near and over the norm bound, tamperings,
malformed encodings) plus random mutations of valid ones: a felt set to an edge value or flipped by
one bit, a changed length, message or salt, a hint or an s1 coefficient moved (s1 re-hinted, so
only the norm and the hash decide). snforge screens them in batches. Each input the patch answers
unlike the reference, and each rejection over 1.25 times the patch's worst valid gas, is judged
again by falcon1024_eval.attack exactly as an attack job is, so a reported break is one the evaluator
would grant. The result, the last line of standard output, lists those breaks with their vectors,
ready for `pvfast remote falcon file`.
"""
from __future__ import annotations

import base64
import json
import random
import sys
import tempfile
import time
from pathlib import Path

from . import attack, cases, falcon1024 as F, policy, workspace
from .cairo_tests import Case
from .signer import FalconSigner, Key, Signed

SCHEMA = "provably.fast/falcon1024-fuzz/1"
BASELINE = Path("/opt/falcon1024/baseline")
FALCON_PY = Path("/opt/falcon1024/falconpy")
EDGES = (0, 1, 2, F.Q - 1, F.Q, F.Q + 1, (1 << 64) - 1, 1 << 64, (1 << 128) - 1, 1 << 128, F.FELT_PRIME - 1)
SALT_EDGES = (0, 1, F.SALT_HALF_LIMIT - 1, F.SALT_HALF_LIMIT, F.FELT_PRIME - 1)
LABELS = ("sig_edge", "key_edge", "sig_bit", "key_bit", "message_bit", "s1_rehinted", "hint", "salt", "length")
CONFIRM = 8  # each confirmation is a build of its own
BATCH = 300  # inputs per snforge run: about 1,300 in one test crate no longer build


def mutation(rng: random.Random, signed: Signed, signer: FalconSigner, key: Key, name: str) -> Case:
    """One random change to a valid input; its expected verdict is the reference's."""
    m, pk, sig = signed.message, list(signed.public_key), list(signed.signature)
    kind = rng.randrange(len(LABELS))
    if kind == 0:
        sig[rng.randrange(len(sig))] = rng.choice(EDGES)
    elif kind == 1:
        pk[rng.randrange(len(pk))] = rng.choice(EDGES)
    elif kind in (2, 3):
        felts = sig if kind == 2 else pk
        index = rng.randrange(len(felts))
        felts[index] = (felts[index] ^ (1 << rng.randrange(251))) % F.FELT_PRIME
    elif kind == 4:
        m = (m ^ (1 << rng.randrange(251))) % F.FELT_PRIME
    elif kind == 5:
        s1 = F.unpack_1024(sig[0:57])
        index = rng.randrange(1024)
        s1[index] = (s1[index] + rng.choice((1, -1, 2, -2, F.Q // 2, F.Q - 1))) % F.Q
        sig = F.pack_1024(s1) + sig[57:59] + F.pack_1024(signer.product(key, s1))
    elif kind == 6:
        hint = F.unpack_1024(sig[59:116])
        index = rng.randrange(1024)
        hint[index] = (hint[index] + rng.choice((1, -1, F.Q // 2))) % F.Q
        sig = sig[:59] + F.pack_1024(hint)
    elif kind == 7:
        sig[57 + rng.randrange(2)] = rng.choice(SALT_EDGES)
    else:
        felts = sig if rng.random() < 0.5 else pk
        if len(felts) > 1 and rng.random() < 0.5:
            del felts[rng.randrange(len(felts))]
        else:
            felts.insert(rng.randrange(len(felts) + 1), rng.choice(EDGES))
    return Case(f"{name}_{LABELS[kind]}", m, tuple(pk), tuple(sig), F.verify(m, pk, sig).valid)


def inputs(signer: FalconSigner, rng: random.Random, keys: int, mutations: int) -> list[Case]:
    """The evaluator's checks on fresh keys, then mutations of eight valid signatures."""
    out = cases.fresh(signer, keys, rng)
    made = [signer.keygen() for _ in range(2)]
    signed = [(key, signer.sign(key, rng.randrange(F.FELT_PRIME))) for key in made for _ in range(4)]
    for index in range(mutations):
        key, valid = signed[index % len(signed)]
        out.append(mutation(rng, valid, signer, key, f"z{index:04d}"))
    return out


def _felts(values: tuple[int, ...]) -> str:
    return ", ".join(hex(v) for v in values)


def render(checks: list[Case]) -> str:
    """ok_<case> for inputs the reference accepts; no_<case> and its gas baseline base_<case> for
    the rest, so a rejection's cost is the difference between the two."""
    out = ["use pqbench_falcon_1024::Falcon1024Verifier;", "use pqbench_interface::PqSignatureVerifier;", ""]
    for case in checks:
        body = [f"    let pk = array![{_felts(case.public_key)}];", f"    let sig = array![{_felts(case.signature)}];"]
        call = f"Falcon1024Verifier::verify({hex(case.message)}, pk.span(), sig.span())"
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
        baseline: Path = BASELINE, falcon_py: Path = FALCON_PY) -> dict:
    started = time.time()
    result: dict = {"schema": SCHEMA, "seed": seed}

    def finish(verdict: str, **extra) -> dict:
        result.update(verdict=verdict, duration_s=round(time.time() - started, 1), **extra)
        return result

    checks = inputs(FalconSigner(falcon_py), random.Random(seed), keys, mutations)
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
        workspace.add_package(tree, render(batch))
        outcome = workspace.snforge(tree, 3600, True)
        if outcome.timed_out or outcome.duplicate_tests or not outcome.tests:
            return finish("INFRASTRUCTURE_FAILED", reason_code="SCREEN_DID_NOT_RUN", cases=len(checks),
                          log_tail=outcome.output[-2000:])
        found += suspects(batch, outcome.tests, max_valid_gas)
    breaks = []
    for index, case in enumerate(found[:CONFIRM]):
        probe = Case("attack", case.message, case.public_key, case.signature, None)
        judged = attack.run(baseline, patch, probe, root / f"confirm{index}", True, max_valid_gas)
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
                     int(job.get("keys", 4)), int(job.get("mutations", 300)),
                     limit if isinstance(limit, int) and limit > 0 else None,
                     Path(tempfile.mkdtemp(prefix="falcon1024-fuzz-")))
    except Exception as error:  # the fuzzer's own failure
        result = {"schema": SCHEMA, "verdict": "INFRASTRUCTURE_FAILED", "reason_code": "FUZZ_ERROR",
                  "error": f"{type(error).__name__}: {error}"[:500]}
    sys.stdout.write("\n" + json.dumps(result, sort_keys=True, separators=(",", ":")) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())

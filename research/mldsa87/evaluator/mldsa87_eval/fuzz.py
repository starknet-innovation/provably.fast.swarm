"""Hammer one patch: hundreds of inputs at once, each judged by the patch's account path and by the
reference.

    python -m mldsa87_eval.fuzz < job.json

The job is {"patch_base64": ..., "seed": int, "keys": int, "mutations": int, "max_valid_gas": int
| null}, read from standard input as the evaluator image reads its jobs. The inputs are the
evaluator's own checks on fresh keys (valid signatures, z over its bound, tamperings, malformed
encodings and hints) and on a zero-t1 key, plus random mutations of valid ones: a felt set to an
edge value or flipped by one bit, a changed length or message, a z coefficient moved or set to an
edge of its bound, a hint moved, recounted or padded, a bit of c_tilde flipped. snforge screens
them in batches. Each input
the patch answers unlike the reference, and each rejection whose cached check costs over 1.25 times
the patch's worst valid transaction, is judged again by mldsa87_eval.attack exactly as an attack job
is, so a reported break is one the evaluator would grant. The result, the last line of standard
output, lists those breaks with their vectors, ready for `pvfast remote mldsa87 file`.
"""
from __future__ import annotations

import base64
import json
import random
import sys
import tempfile
import time
from pathlib import Path

from . import attack, cairo_tests, cases, mldsa87 as M, policy, workspace
from .cairo_tests import Case
from .signer import MlDsaSigner, Signed

SCHEMA = "provably.fast/mldsa87-fuzz/1"
BASELINE = Path("/opt/mldsa87/baseline")
EDGES = (0, 1, 2, (1 << 64) - 1, 1 << 64, (1 << 152) - 1, 1 << 152, (1 << 128) - 1, 1 << 128,
         (1 << 248) - 1, 1 << 248, M.FELT_PRIME - 1)
Z_EDGES = (M.GAMMA1 - M.BETA, M.GAMMA1 - M.BETA - 1, -(M.GAMMA1 - M.BETA), -(M.GAMMA1 - M.BETA - 1),
           M.GAMMA1, -(M.GAMMA1 - 1), 0)
LABELS = ("sig_edge", "key_edge", "sig_bit", "key_bit", "message_bit", "z_moved", "z_edge", "hint",
          "c_tilde", "length")
CONFIRM = 8  # each confirmation is a build of its own
BATCH = 300  # inputs per snforge run


def _z(rng: random.Random, sig: list[int], edge: bool) -> list[int]:
    data = M.unpack_felts(sig, M.SIG_BYTES)
    z = M.z_coefficients(data)
    index = rng.randrange(len(z))
    if edge:
        z[index] = rng.choice(Z_EDGES)
    else:
        z[index] = min(M.GAMMA1, max(-(M.GAMMA1 - 1), z[index] + rng.choice((1, -1, 2, -2, M.BETA, -M.BETA))))
    return M.pack_felts(data[:M.C_TILDE_BYTES] + M.z_bytes(z) + data[cases.HINT_AT:])


def _hint(rng: random.Random, sig: list[int]) -> list[int]:
    data = bytearray(M.unpack_felts(sig, M.SIG_BYTES))
    choice = rng.randrange(3)
    if choice == 0:  # a position byte (or a padding byte) set anew
        data[cases.HINT_AT + rng.randrange(M.OMEGA)] = rng.randrange(256)
    elif choice == 1:  # a count moved by one
        at = cases.HINT_AT + M.OMEGA + rng.randrange(M.K)
        data[at] = (data[at] + rng.choice((1, -1))) % 256
    else:  # a count set to an edge
        data[cases.HINT_AT + M.OMEGA + rng.randrange(M.K)] = rng.choice((0, M.OMEGA, M.OMEGA + 1, 255))
    return M.pack_felts(bytes(data))


def mutation(rng: random.Random, signed: Signed, name: str) -> Case:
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
        felts[index] = (felts[index] ^ (1 << rng.randrange(251))) % M.FELT_PRIME
    elif kind == 4:
        m = (m ^ (1 << rng.randrange(251))) % M.FELT_PRIME
    elif kind in (5, 6):
        sig = _z(rng, sig, kind == 6)
    elif kind == 7:
        sig = _hint(rng, sig)
    elif kind == 8:
        data = bytearray(M.unpack_felts(sig, M.SIG_BYTES))
        data[rng.randrange(M.C_TILDE_BYTES)] ^= 1 << rng.randrange(8)
        sig = M.pack_felts(bytes(data))
    else:
        felts = sig if rng.random() < 0.5 else pk
        if len(felts) > 1 and rng.random() < 0.5:
            del felts[rng.randrange(len(felts))]
        else:
            felts.insert(rng.randrange(len(felts) + 1), rng.choice(EDGES))
    return Case(f"{name}_{LABELS[kind]}", m, tuple(pk), tuple(sig), M.verify_felts(m, pk, sig).valid)


def inputs(signer: MlDsaSigner, rng: random.Random, keys: int, mutations: int) -> list[Case]:
    """The evaluator's checks on fresh keys and on a zero-t1 key, then mutations of eight valid
    signatures."""
    out = cases.fresh(signer, keys, rng) + cases.zero_key("zero_t1")
    made = [signer.keygen() for _ in range(2)]
    signed = [signer.sign(key, rng.randrange(M.FELT_PRIME)) for key in made for _ in range(4)]
    for index in range(mutations):
        out.append(mutation(rng, signed[index % len(signed)], f"z{index:04d}"))
    return out


def render(checks: list[Case]) -> str:
    """ok_<case> for inputs the reference accepts; no_<case> and its gas baseline base_<case>, which
    builds the key's parts and nothing else, for the rest, so a rejection's cost is the difference
    between the two.

    Screening runs fast at the crate level (`cache::part` + `cache::verify_cached`) on patches that
    have already passed `score.py`'s `forbidden_syscalls` and deployed-account checks; every suspect
    is then confirmed authoritatively by `attack.run()` inside the deployed account `__validate__`
    context."""
    out = [cairo_tests.CRATE]
    for case in checks:
        body = [f"    let pk: Array<felt252> = array![{cairo_tests.felts(case.public_key)}];",
                f"    let sig: Array<felt252> = array![{cairo_tests.felts(case.signature)}];"]
        call = f"verify({hex(case.message)}, pk.span(), sig.span())"
        if case.expect:
            out += ["#[test]", f"fn ok_{case.name}() {{", *body, f"    assert!({call});", "}", ""]
            continue
        out += ["#[test]", f"fn no_{case.name}() {{", *body, f"    assert!(!{call});", "}", "",
                "#[test]", f"fn base_{case.name}() {{", *body, "    let _stored = parts(pk.span());",
                "    assert!(sig.len() + 1 != 0);", "}", ""]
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

    checks = inputs(MlDsaSigner(), random.Random(seed), keys, mutations)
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
                     int(job.get("keys", 2)), int(job.get("mutations", 300)),
                     limit if isinstance(limit, int) and limit > 0 else None,
                     Path(tempfile.mkdtemp(prefix="mldsa87-fuzz-")))
    except Exception as error:  # the fuzzer's own failure
        result = {"schema": SCHEMA, "verdict": "INFRASTRUCTURE_FAILED", "reason_code": "FUZZ_ERROR",
                  "error": f"{type(error).__name__}: {error}"[:500]}
    sys.stdout.write("\n" + json.dumps(result, sort_keys=True, separators=(",", ":")) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())

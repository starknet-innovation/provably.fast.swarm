"""The baseline circuit of each unit: `build(name)` returns a Circuit. The units and their
registers are research/quantum/evaluator/units.json; the Python here only builds circuits, the
evaluator judges them."""
from __future__ import annotations

import json
from pathlib import Path

from ..circuit import Circuit

# The units file sits beside the kit in the repository (research/quantum/evaluator) and inside it in
# the zip the site serves (qkit-kit/evaluator).
_HERE = Path(__file__).resolve()
UNITS_FILE = next((path for path in (_HERE.parents[3] / "evaluator" / "units.json", _HERE.parents[2] / "evaluator" / "units.json")
                   if path.exists()), _HERE.parents[2] / "evaluator" / "units.json")


def units() -> dict:
    return json.loads(UNITS_FILE.read_text())["units"]


def build(name: str) -> Circuit:
    spec = units()[name]
    kind = spec["kind"]
    if kind == "modmul":
        from .modmul import build_modmul
        return build_modmul(int(spec["modulus"], 16), spec["bits"])
    if kind == "modinv":
        from .modinv import build_modinv
        return build_modinv(int(spec["modulus"], 16), spec["bits"])
    if kind == "ecadd":
        from .ecadd import build_ecadd
        return build_ecadd(int(spec["modulus"], 16), spec["bits"])
    if kind == "blake2s":
        from .blake2s import build_blake2s
        return build_blake2s()
    if kind == "poseidon2_m31":
        from .poseidon2 import build_poseidon2
        return build_poseidon2()
    raise ValueError(f"no baseline for {name}")

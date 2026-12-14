"""Check the image's signer against the reference before any job runs, at image build.

    python -m mldsa87_eval.selfcheck

Signs on fresh keys, builds every check case (each case's expectation is asserted against the
reference as it is built, and every signature against dilithium-py's verifier), and loads the
fixed boundary vectors. Any disagreement fails the build.
"""
from __future__ import annotations

import random
import sys

from . import cases, score
from .signer import MlDsaSigner


def main() -> int:
    built = cases.fresh(MlDsaSigner(), 2, random.Random()) + cases.load(score.BOUNDARY, "edge")
    print(f"selfcheck: {len(built)} cases agree with the reference")
    return 0


if __name__ == "__main__":
    sys.exit(main())

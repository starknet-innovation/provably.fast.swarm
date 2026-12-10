"""Fill every Scarb and Starknet Foundry cache once, at image build, so jobs run with no network.

    python -m falcon1024_eval.warm --baseline DIR --work DIR
"""
from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

from . import cairo_tests, workspace


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=Path, required=True)
    parser.add_argument("--work", type=Path, required=True)
    args = parser.parse_args(argv)
    tree = workspace.prepare(args.baseline, args.work)
    workspace.add_package(tree, "#[test]\nfn warm() {\n    assert!(1 + 1 == 2);\n}\n")
    subprocess.run(["snforge", "test", "-p", cairo_tests.PACKAGE], cwd=tree, check=True)
    subprocess.run(["scarb", "build", "-p", "pq_accounts"], cwd=tree, check=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())

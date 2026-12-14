"""Makes the held-out inputs of @NAME@: once per season, on the evaluator machine.

Never commit what it writes. A participant who can read the inputs can tune a patch to them. It
prints the set's SHA-256; a pull request copies that into [held_out] sha256 in challenge.toml, so
anyone can tell which set scored a result. If the set is small enough to guess, publish a salted
hash instead and keep the salt on the evaluator machine. For an example, see
research/falcon/evaluator/falcon_eval/hidden.py in the provably.fast repository.

This is a stub: it makes nothing yet."""
from __future__ import annotations

import sys


def main() -> int:
    print("hidden.py: not written yet; it makes no inputs", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())

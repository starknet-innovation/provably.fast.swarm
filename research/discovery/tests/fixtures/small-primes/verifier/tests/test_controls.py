"""Controls for the certified verifier of small-primes (rfcs/0004-verifier-controls.md):

  positive  a list of eight primes passes with a count of 8: exit 0;
  negative  a list with 9 in it is refused, NOT_PRIME at item 1: exit 1;
  no-op     an empty list earns nothing: exit 0 and a count of 0."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

VERIFIER = Path(__file__).resolve().parents[1]


def run(control: str) -> tuple[int, dict]:
    """Run check.py on tests/controls/CONTROL; return its exit status and its last line."""
    done = subprocess.run([sys.executable, "-I", str(VERIFIER / "check.py"),
                           str(VERIFIER / "tests" / "controls" / control)],
                          capture_output=True, text=True, timeout=600)
    lines = done.stdout.strip().splitlines()
    return done.returncode, json.loads(lines[-1]) if lines else {}


class Controls(unittest.TestCase):
    def test_positive(self) -> None:
        self.assertEqual(run("good.json"), (0, {"valid": True, "count": 8}))

    def test_negative(self) -> None:
        self.assertEqual(run("bad.json"), (1, {"valid": False, "reason": "NOT_PRIME", "item": 1}))

    def test_no_op(self) -> None:
        self.assertEqual(run("empty.json"), (0, {"valid": True, "count": 0}))


if __name__ == "__main__":
    unittest.main()

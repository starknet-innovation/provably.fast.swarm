"""Controls for the certified verifier of @NAME@.

A control is an input with the result the verifier must give for it (provably.fast's RFC 0004,
"Controls every verifier ships with"). A certified verifier ships three:

  positive  a known good input passes with the stated result: exit 0 and its count;
  negative  a known bad input is refused for the stated reason: exit 1;
  no-op     an input that lists nothing earns nothing: exit 0 and a count of 0.

Each test fails until it is written. To write one, put its input in tests/controls/, call run() on
it, and compare the exit status and the last line with what the control expects. Never make a test
pass without a real input and a real expected result. Every confirmed catch becomes one more
negative control once its fix is live."""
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
    if not lines:
        raise AssertionError(
            f"no JSON receipt on stdout (returncode={done.returncode}, "
            f"stdout={done.stdout!r}, stderr={done.stderr!r})"
        )
    try:
        receipt = json.loads(lines[-1])
    except ValueError as exc:
        raise AssertionError(
            f"last line of stdout is not valid JSON: {exc} (returncode={done.returncode}, "
            f"stdout={done.stdout!r}, stderr={done.stderr!r})"
        ) from exc
    if not isinstance(receipt, dict):
        raise AssertionError(
            f"last line of stdout is not a JSON object (returncode={done.returncode}, "
            f"stdout={done.stdout!r}, stderr={done.stderr!r})"
        )
    return done.returncode, receipt


class Controls(unittest.TestCase):
    def test_positive(self) -> None:
        # Once written, for example: self.assertEqual(run("good.json"), (0, {"valid": True, "count": 12}))
        self.fail("Write the positive control: a known good input and the result it must give.")

    def test_negative(self) -> None:
        # One item that does not meet the definition; the verifier says which and why.
        self.fail("Write the negative control: a known bad input and the reason it must be refused.")

    def test_no_op(self) -> None:
        # An input that lists nothing: accepted, and it earns nothing.
        self.fail("Write the no-op control: an input that lists nothing must earn nothing.")


if __name__ == "__main__":
    unittest.main()

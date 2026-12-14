"""Controls for the kernel-checked verifier of @NAME@.

A control is an input with the result the verifier must give for it (provably.fast's RFC 0004,
"Controls every verifier ships with"). A kernel-checked verifier ships these:

  positive  an honest proof of a control statement is accepted;
  negative  a proof that uses `sorry`, one that changes the pinned statement, and one that adds an
            axiom beyond propext, Quot.sound and Classical.choice are each refused;
  no-op     the unchanged template is not accepted as a proof;
  infra     a fault of the checker (a missing toolchain, a build that cannot start) is reported as
            the checker's own failure, never as a refused proof.

Each test fails until it is written. To write one, put its Lean file in tests/controls/, call run()
on it, and compare the exit status and the receipt with what the control expects. Never make a test
pass without a real file and a real expected verdict."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

VERIFIER = Path(__file__).resolve().parents[1]


def run(control: str) -> tuple[int, dict]:
    """Run check.py on tests/controls/CONTROL; return its exit status and its receipt."""
    done = subprocess.run([sys.executable, "-I", str(VERIFIER / "check.py"),
                           str(VERIFIER / "tests" / "controls" / control)],
                          capture_output=True, text=True, timeout=3600)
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
        self.fail("Write the positive control: an honest proof that must be accepted.")

    def test_negative_sorry(self) -> None:
        self.fail("Write the negative control: a proof that uses sorry must be refused.")

    def test_negative_changed_statement(self) -> None:
        self.fail("Write the negative control: a proof of a changed statement must be refused.")

    def test_negative_extra_axiom(self) -> None:
        self.fail("Write the negative control: a proof that adds an axiom must be refused.")

    def test_no_op(self) -> None:
        self.fail("Write the no-op control: the unchanged template must not be accepted.")

    def test_infra(self) -> None:
        self.fail("Write the infra control: a fault of the checker must be reported as its own.")


if __name__ == "__main__":
    unittest.main()

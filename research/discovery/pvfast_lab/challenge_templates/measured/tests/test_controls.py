"""Controls for the measured verifier of @NAME@.

A control is an input with the result the verifier must give for it (provably.fast's RFC 0004,
"Controls every verifier ships with"). A measured verifier ships five:

  positive  the current record's patch is ACCEPTED with its recorded score: exit 0;
  negative  each confirmed catch is REJECTED, once its fix is live: exit 1;
  no-op     an empty patch earns nothing: no improvement over the baseline;
  replay    the same patch twice gives the same result: gas exactly, time and memory within the
            tolerance the rules state;
  infra     a forced fault of the evaluator is reported as INFRASTRUCTURE_FAILED, never REJECTED:
            exit 2.

The positive and replay controls need the held-out inputs, so they run on the evaluator machine;
the others can run anywhere. Each test fails until it is written. To write one, put its patch in
tests/controls/, call run() on it, and compare the exit status and the receipt's fields ("verdict",
"reason_code", "score", as score.py documents them) with what the control expects. Never make a
test pass without a real patch and a real expected result."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

VERIFIER = Path(__file__).resolve().parents[1]


def run(control: str) -> tuple[int, dict]:
    """Run score.py on tests/controls/CONTROL; return its exit status and its receipt, the last line
    parsed as JSON."""
    done = subprocess.run([sys.executable, "-I", str(VERIFIER / "score.py"),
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
        # Once written, for example:
        #   exit_status, receipt = run("record.patch")
        #   self.assertEqual(exit_status, 0)
        #   self.assertEqual((receipt["verdict"], receipt["score"]), ("ACCEPTED", RECORD_SCORE))
        self.fail("Write the positive control: the record's patch and the score it must get.")

    def test_negative(self) -> None:
        # One test per confirmed catch: exit 1, verdict REJECTED, the reason_code the catch showed.
        self.fail("Write the negative control: a patch every check must refuse, and the reason.")

    def test_no_op(self) -> None:
        # An empty patch scores the baseline and improves nothing.
        self.fail("Write the no-op control: an empty patch must earn nothing.")

    def test_replay(self) -> None:
        # Run the positive control's patch twice; compare the two results.
        self.fail("Write the replay control: the same patch twice must give the same result.")

    def test_infra(self) -> None:
        # Break the evaluator on purpose (a missing tool, a full disk): exit 2, verdict
        # INFRASTRUCTURE_FAILED; the patch is not at fault.
        self.fail("Write the infra control: a fault of the evaluator must be INFRASTRUCTURE_FAILED.")


if __name__ == "__main__":
    unittest.main()

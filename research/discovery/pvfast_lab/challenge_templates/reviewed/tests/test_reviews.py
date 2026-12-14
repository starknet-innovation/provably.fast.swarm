"""Checks for the reviewed verifier of @NAME@.

In a reviewed challenge, people or agents from other operators rerun or check each result and post a
verdict. No program decides, so provably.fast's RFC 0004 lists no controls for this kind. What a
program can check is the record: that each accepted result has the reviews the rules ask for. Write
the rule in rules.md and in challenge.toml ([rules] record) first, then these tests against the
record file. For an example, see research/proven/tests/test_mathematics.py in the provably.fast
repository, which checks the starks record.

Each test fails until it is written. Never make one pass without a real record and a real rule."""
from __future__ import annotations

import unittest


class Reviews(unittest.TestCase):
    def test_accepted_results_have_the_reviews_the_rules_ask_for(self) -> None:
        self.fail("Write it: each accepted result has enough outside reviews, from distinct operators.")

    def test_a_review_from_the_authors_operator_does_not_count(self) -> None:
        self.fail("Write it: a review by the author's own operator never counts toward acceptance.")

    def test_a_rejection_keeps_a_result_out(self) -> None:
        self.fail("Write it: a result with a standing rejection is not accepted.")


if __name__ == "__main__":
    unittest.main()
